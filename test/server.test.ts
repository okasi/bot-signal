import { describe, expect, it, beforeEach, vi } from "vitest";
import path from "node:path";
import fs from "node:fs";
import os from "node:os";
import {
  aggregateServerSuspicionScore,
  buildServerSignals,
  contextFromHeaders,
  createIpListChecker,
  detectServerClient,
  detectServerClientAsync,
  enrichServerContext,
  findTlsFingerprintEntry,
  getDefaultIpDataDir,
  getIpListChecker,
  getTimezoneOffsetMinutes,
  getUserAgentFamily,
  isAcceptLanguageGeoMismatch,
  isBrowserLikeUserAgent,
  isBotUserAgent,
  isClientHintsMismatch,
  isClientHintsMobileMismatch,
  isClientLanguageMismatch,
  isClientPlatformMismatch,
  isClientUserAgentMismatch,
  isDatacenterBrowserMismatch,
  isKnownSuspiciousTlsFingerprint,
  isMissingTlsFingerprint,
  isMissingBrowserHeaders,
  isMissingClientHints,
  isMissingUserAgent,
  isScriptingUserAgent,
  isTimezoneMismatch,
  isTlsUserAgentMismatch,
  isValidJa3Hash,
  KNOWN_SUSPICIOUS_TLS_FINGERPRINTS,
  normalizeTlsFingerprint,
  parseIp,
  preloadIpLists,
  resetIpListCheckerCache,
  resolveServerConfidence,
} from "../src/server/index.js";
import { buildRequestContext } from "../src/engine/handler.js";

const CHROME_UA =
  "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/121.0.0.0 Safari/537.36";

function createFixtureDataDir(): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "bot-signal-data-"));
  fs.writeFileSync(
    path.join(dir, "abuse_ip_db_30d_ips.csv"),
    "198.51.100.10\n203.0.113.20      # TH  AS23969   TOT Public Company Limited\n",
    "utf-8",
  );
  fs.writeFileSync(
    path.join(dir, "icloud_private_relay_ip_ranges.csv"),
    " 172.224.226.0/27 , GB \n2a02:26f7:b000:4000::/64,US\nnot-a-cidr,ZZ\n192.0.2.0/not-a-prefix,ZZ\n192.0.2.0/33,ZZ\n2a02:26f7::/129,ZZ\n",
    "utf-8",
  );
  fs.writeFileSync(
    path.join(dir, "datacenter_ip_ranges.csv"),
    "3.0.0.0,3.1.255.255,Amazon AWS,http://www.amazon.com/aws/\n 4.0.0.0 , 4.0.0.255 , Google Cloud , https://cloud.google.com/\n5.0.0.255,5.0.0.0,Reversed Range,https://example.com/\n6.0.0.0,2001:db8::1,Mixed Range,https://example.com/\n2001:db8::,2001:db8::ff,IPv6 Host,https://example.com/\n2001:db8::2,2001:db8::1,IPv6 Reversed,https://example.com/\n",
    "utf-8",
  );
  return dir;
}

function createSparseDataDir(files: {
  abuse?: string;
  datacenter?: string;
  icloud?: string;
}): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "detect-bot-sparse-"));

  fs.writeFileSync(
    path.join(dir, "abuse_ip_db_30d_ips.csv"),
    files.abuse ?? "",
    "utf-8",
  );
  fs.writeFileSync(
    path.join(dir, "datacenter_ip_ranges.csv"),
    files.datacenter ?? "",
    "utf-8",
  );
  fs.writeFileSync(
    path.join(dir, "icloud_private_relay_ip_ranges.csv"),
    files.icloud ?? "",
    "utf-8",
  );

  return dir;
}

describe("ip list checker", () => {
  let dataDir: string;

  beforeEach(() => {
    resetIpListCheckerCache();
    dataDir = createFixtureDataDir();
  });

  it("detects abuse-listed IPs", () => {
    const checker = createIpListChecker(dataDir);
    expect(checker.check("198.51.100.10").isAbuseListedIp).toBe(true);
    expect(checker.check("8.8.8.8").isAbuseListedIp).toBe(false);
  });

  it("parses abuse entries with trailing annotations", () => {
    const checker = createIpListChecker(dataDir);
    expect(checker.check("203.0.113.20").isAbuseListedIp).toBe(true);
    expect(checker.stats.abuseIpCount).toBe(2);
  });

  it("detects datacenter ranges", () => {
    const checker = createIpListChecker(dataDir);
    const match = checker.check("3.0.0.1");

    expect(match.isDatacenterIp).toBe(true);
    expect(match.datacenterProvider).toBe("Amazon AWS");
  });

  it("trims datacenter CSV columns and ignores reversed ranges", () => {
    const checker = createIpListChecker(dataDir);
    const trimmedMatch = checker.check("4.0.0.1");
    const reversedMatch = checker.check("5.0.0.100");

    expect(trimmedMatch.isDatacenterIp).toBe(true);
    expect(trimmedMatch.datacenterProvider).toBe("Google Cloud");
    expect(reversedMatch.isDatacenterIp).toBe(false);
    expect(checker.stats.datacenterRangeCount).toBe(3);
  });

  it("detects IPv6 datacenter ranges", () => {
    const checker = createIpListChecker(dataDir);
    const match = checker.check("2001:db8::42");

    expect(match.isDatacenterIp).toBe(true);
    expect(match.datacenterProvider).toBe("IPv6 Host");
  });

  it("detects iCloud Private Relay ranges", () => {
    const checker = createIpListChecker(dataDir);
    const match = checker.check("172.224.226.1");

    expect(match.isIcloudPrivateRelay).toBe(true);
    expect(match.icloudRelayCountry).toBe("GB");
  });

  it("detects IPv6 iCloud Private Relay ranges", () => {
    const checker = createIpListChecker(dataDir);
    const match = checker.check("2a02:26f7:b000:4000::1f3");

    expect(match.isIcloudPrivateRelay).toBe(true);
    expect(match.icloudRelayCountry).toBe("US");
    expect(checker.check("2a02:26f7:b000:4001::1").isIcloudPrivateRelay).toBe(false);
  });

  it("matches IPv4-mapped IPv6 addresses against IPv4 lists", () => {
    const checker = createIpListChecker(dataDir);

    expect(checker.check("::ffff:198.51.100.10").isAbuseListedIp).toBe(true);
    expect(checker.check("::ffff:3.0.0.1").isDatacenterIp).toBe(true);
    expect(checker.check("::ffff:172.224.226.1").isIcloudPrivateRelay).toBe(true);
  });

  it("matches nothing for invalid input", () => {
    const checker = createIpListChecker(dataDir);
    const match = checker.check("not-an-ip");

    expect(match.isDatacenterIp).toBe(false);
    expect(match.isAbuseListedIp).toBe(false);
    expect(match.isIcloudPrivateRelay).toBe(false);
  });

  it("returns cached checkers per data directory", () => {
    const first = getIpListChecker(dataDir);
    const second = getIpListChecker(dataDir);
    const otherDir = createFixtureDataDir();
    const third = getIpListChecker(otherDir);

    expect(second).toBe(first);
    expect(third).not.toBe(first);
  });

  it("creates a cached checker from the default data directory", () => {
    resetIpListCheckerCache();

    const checker = getIpListChecker();

    expect(checker.stats.datacenterRangeCount).toBeGreaterThan(0);
  });

  it("preloads list data into the shared cache", () => {
    resetIpListCheckerCache();

    const stats = preloadIpLists(dataDir);

    expect(stats.datacenterRangeCount).toBeGreaterThan(0);
    // Subsequent access reuses the primed checker.
    expect(getIpListChecker(dataDir).stats).toBe(stats);
  });

  it("sorts descending and duplicate ranges", () => {
    const sortedDir = createSparseDataDir({
      datacenter:
        "10.0.0.0,10.0.0.255,Ten\n9.0.0.0,9.0.0.255,Nine\n9.0.0.0,9.0.0.255,Nine Duplicate\n",
      icloud:
        "2001:db8:2::/64,US\n2001:db8:1::/64,CA\n2001:db8:1::/64,CA\n",
    });
    const checker = createIpListChecker(sortedDir);

    expect(checker.check("9.0.0.1").isDatacenterIp).toBe(true);
    expect(checker.check("2001:db8:1::1").isIcloudPrivateRelay).toBe(true);
  });

  it("warns and matches nothing when list data is missing", () => {
    const emptyDir = fs.mkdtempSync(path.join(os.tmpdir(), "detect-bot-empty-"));
    const warning = vi.spyOn(process, "emitWarning").mockImplementation(() => {});

    try {
      const checker = createIpListChecker(emptyDir);

      expect(checker.stats).toEqual({
        abuseIpCount: 0,
        datacenterRangeCount: 0,
        icloudRelayRangeCount: 0,
      });
      expect(checker.check("8.8.8.8")).toMatchObject({
        isDatacenterIp: false,
        isAbuseListedIp: false,
        isIcloudPrivateRelay: false,
      });
      expect(warning).toHaveBeenCalledOnce();
    } finally {
      warning.mockRestore();
    }
  });

  it("exposes the bundled default data directory", () => {
    expect(getDefaultIpDataDir()).toContain("data");
  });

  it("falls back to the package-relative data path when probing misses", () => {
    const exists = vi.spyOn(fs, "existsSync").mockReturnValue(false);

    try {
      expect(getDefaultIpDataDir()).toContain("data");
    } finally {
      exists.mockRestore();
    }
  });
});

describe("parseIp", () => {
  it("parses IPv4 addresses", () => {
    expect(parseIp("192.168.1.1")).toEqual({
      kind: "ipv4",
      value: (192 << 24 | 168 << 16 | 1 << 8 | 1) >>> 0,
      canonical: "192.168.1.1",
    });
    expect(parseIp("0.0.0.0")?.value).toBe(0);
    expect(parseIp("255.255.255.255")?.value).toBe(0xffffffff);
  });

  it("rejects malformed IPv4 addresses", () => {
    expect(parseIp("256.1.1.1")).toBeNull();
    expect(parseIp("1.2.3")).toBeNull();
    expect(parseIp("1.2.3.4.5")).toBeNull();
    expect(parseIp("01.2.3.4")).toBeNull();
    expect(parseIp("1.2.3.x")).toBeNull();
    expect(parseIp("")).toBeNull();
    expect(parseIp("not-an-ip")).toBeNull();
  });

  it("parses IPv6 addresses with compression", () => {
    expect(parseIp("::1")).toEqual({ kind: "ipv6", value: 1n, canonical: "0:0:0:0:0:0:0:1" });
    expect(parseIp("2a02:26f7::")?.value).toBe(0x2a02_26f7n << 96n);
    expect(parseIp("2001:db8:0:0:0:0:0:1")?.canonical).toBe("2001:db8:0:0:0:0:0:1");
    expect(parseIp("FE80::1%eth0")?.canonical).toBe("fe80:0:0:0:0:0:0:1");
  });

  it("rejects malformed IPv6 addresses", () => {
    expect(parseIp(":::1")).toBeNull();
    expect(parseIp("2001:db8")).toBeNull();
    expect(parseIp("1:2:3:4:5:6:7:8:9")).toBeNull();
    expect(parseIp("2001:db8::fffff")).toBeNull();
    expect(parseIp("1:2:3:4:5:6:7:8::")).toBeNull();
    expect(parseIp("2001::db8::1")).toBeNull();
    expect(parseIp("::ffff:999.1.1.1")).toBeNull();
    expect(parseIp("2001:db8::gggg")).toBeNull();
    // Additional adversarial cases
    expect(parseIp("::ffff:0.0.0.0")).toEqual({ kind: "ipv4", value: 0, canonical: "0.0.0.0" });
    expect(parseIp("  192.168.1.1  ")).toEqual({ kind: "ipv4", value: (192 << 24 | 168 << 16 | 1 << 8 | 1) >>> 0, canonical: "192.168.1.1" });
    expect(parseIp("::1%eth0")).toEqual({ kind: "ipv6", value: 1n, canonical: "0:0:0:0:0:0:0:1" });
    expect(parseIp("2001:db8::1:2:3:4:5:6:7")).toBeNull(); // too many groups
  });

  it("normalizes IPv4-mapped IPv6 to IPv4", () => {
    expect(parseIp("::ffff:198.51.100.10")).toEqual({
      kind: "ipv4",
      value: (198 << 24 | 51 << 16 | 100 << 8 | 10) >>> 0,
      canonical: "198.51.100.10",
    });
    expect(parseIp("::ffff:c633:640a")?.canonical).toBe("198.51.100.10");
  });
});

describe("detectServerClient with IP lists", () => {
  let dataDir: string;

  beforeEach(() => {
    resetIpListCheckerCache();
    dataDir = createFixtureDataDir();
  });

  it("flags abuse-listed IPs", async () => {
    const result = await detectServerClientAsync(
      {
        clientIp: "198.51.100.10",
        userAgent: CHROME_UA,
      },
      { dataDir, lookupGeo: false },
    );

    expect(
      result.signals.find((signal) => signal.id === "abuse-listed-ip")?.triggered,
    ).toBe(true);
    expect(result.isLegitClient).toBe(false);
  });

  it("flags datacenter IPs with browser user agents", async () => {
    const result = await detectServerClientAsync(
      {
        clientIp: "3.0.0.1",
        userAgent: CHROME_UA,
      },
      { dataDir, lookupGeo: false },
    );

    expect(result.context.isDatacenterIp).toBe(true);
    expect(
      result.signals.find((signal) => signal.id === "datacenter-browser-mismatch")
        ?.triggered,
    ).toBe(true);
  });
});

describe("detectServerClient sync", () => {
  it("does not block on a lone timezone mismatch (VPN/traveler)", () => {
    const result = detectServerClient({
      ipTimezone: "America/New_York",
      clientTimezone: "Europe/Berlin",
      userAgent: CHROME_UA,
      acceptLanguage: "en-US,en;q=0.9",
      ipCountry: "US",
    });

    expect(
      result.signals.find((s) => s.id === "timezone-mismatch")?.triggered,
    ).toBe(true);
    expect(result.confidence).toBe("high");
    // Strong but sub-threshold on its own.
    expect(result.suspicionScore).toBeCloseTo(0.45);
    expect(result.isLegitClient).toBe(true);
  });

  it("blocks a timezone mismatch that stacks with another signal", () => {
    const result = detectServerClient({
      ipTimezone: "America/New_York",
      clientTimezone: "Europe/Berlin",
      userAgent: CHROME_UA,
      isDatacenterIp: true,
      acceptLanguage: "en-US,en;q=0.9",
      ipCountry: "US",
    });

    expect(result.suspicionScore).toBeGreaterThanOrEqual(0.5);
    expect(result.isLegitClient).toBe(false);
  });

  it("keeps clean requests legit and honors custom thresholds", () => {
    const clean = detectServerClient({ userAgent: CHROME_UA });
    const strict = detectServerClient(
      {
        acceptLanguage: "en-GB,en;q=0.9",
        ipCountry: "US",
      },
      { scoreThreshold: 0.1 },
    );

    expect(clean.suspicionScore).toBe(0);
    expect(clean.confidence).toBe("low");
    expect(clean.isLegitClient).toBe(true);
    expect(clean.automation).toMatchObject({
      isAutomated: false,
      kind: "unknown",
      alternatives: [],
    });
    expect(strict.isLegitClient).toBe(false);
  });

  it.each([
    ["curl/8.10.0", "curl"],
    ["python-requests/2.32", "python"],
    ["Go-http-client/2.0", "go"],
    ["okhttp/4.12", "java"],
  ] as const)("blocks and attributes scripting UA %s", (userAgent, kind) => {
    const result = detectServerClient({ userAgent });

    expect(result.isLegitClient).toBe(false);
    expect(result.automation.kind).toBe(kind);
    expect(result.automation.confidence).toBe("medium");
    expect(
      result.signals.find((signal) => signal.id === "scripting-user-agent")
        ?.triggered,
    ).toBe(true);
  });

  it("preserves exact attribution below a lenient enforcement threshold", () => {
    const result = detectServerClient(
      { userAgent: "curl/8.10.0" },
      { scoreThreshold: 0.8 },
    );

    expect(result.suspicionScore).toBe(0.75);
    expect(result.isLegitClient).toBe(true);
    expect(result.automation).toMatchObject({
      isAutomated: true,
      kind: "curl",
      confidence: "medium",
    });
  });

  it("keeps custom TLS risk separate below a lenient enforcement threshold", () => {
    const result = detectServerClient(
      { tlsFingerprint: "custom-prefix-extra" },
      {
        suspiciousTlsFingerprints: ["custom-prefix"],
        scoreThreshold: 0.8,
      },
    );

    expect(result.isLegitClient).toBe(true);
    expect(result.automation).toMatchObject({
      isAutomated: false,
      kind: "unknown",
    });
    expect(result.automation.evidence).toEqual([]);
  });

  it("does not infer a scripting family from TLS with a browser UA", () => {
    const result = detectServerClient({
      userAgent: CHROME_UA,
      tlsFingerprint: "e7d705a3286e19ea42f587b344ee6865",
    });

    expect(result.automation.kind).toBe("unknown");
  });

  it("uses the scripting UA as identity and TLS only as corroboration", () => {
    const curlTls = "b2114619bfb604579bbb31b673619900";
    const conflict = detectServerClient({
      userAgent: "python-requests/2.32",
      tlsFingerprint: "e7d705a3286e19ea42f587b344ee6865",
    });

    expect(conflict.automation).toMatchObject({
      kind: "python",
      confidence: "medium",
      alternatives: [],
    });
    expect(conflict.automation.evidence).toEqual(["User-Agent claims python"]);
    KNOWN_SUSPICIOUS_TLS_FINGERPRINTS.push({
      id: "test-curl",
      label: "Test-only curl fixture",
      hash: curlTls,
      families: ["curl", "scripting"],
      confidence: "medium",
    });
    try {
      const agreement = detectServerClient({
        userAgent: "curl/8.10.0",
        tlsFingerprint: curlTls,
      });
      expect(agreement.automation.kind).toBe("curl");
      expect(agreement.automation.alternatives).toEqual([]);
      expect(agreement.automation.evidence).toContain(
        "TLS fingerprint is compatible with curl",
      );
    } finally {
      KNOWN_SUSPICIOUS_TLS_FINGERPRINTS.pop();
    }
  });

  it("keeps custom suspicious TLS as risk rather than identity", () => {
    const result = detectServerClient(
      { tlsFingerprint: "custom-prefix-extra" },
      { suspiciousTlsFingerprints: ["custom-prefix"] },
    );

    expect(result.automation.kind).toBe("unknown");
    expect(result.automation.evidence).toEqual([]);

    const browser = detectServerClient(
      {
        userAgent: CHROME_UA,
        tlsFingerprint: "custom-prefix-extra",
      },
      { suspiciousTlsFingerprints: ["custom-prefix"] },
    );
    expect(
      browser.signals.find((signal) => signal.id === "known-suspicious-tls"),
    ).toMatchObject({ triggered: true });
    expect(
      browser.signals.find((signal) => signal.id === "tls-user-agent-mismatch"),
    ).toMatchObject({ triggered: false });
    expect(browser.suspicionScore).toBeCloseTo(0.55);
  });

  it("does not turn a Client Hints mismatch into framework attribution", () => {
    const result = detectServerClient({
      userAgent: CHROME_UA,
      secChUa: '"Chromium";v="149", "Google Chrome";v="149"',
    });

    expect(result.isLegitClient).toBe(false);
    expect(result.automation.kind).toBe("unknown");
    expect(result.automation.alternatives).toEqual([]);
    expect(result.context.secChUa).toContain("Chromium");
  });

  it("uses unknown when no family fingerprint is available", () => {
    const result = detectServerClient({ isAbuseListedIp: true });

    expect(result.automation.kind).toBe("unknown");
    expect(result.automation.evidence).toHaveLength(0);
  });

  it("does not turn IP reputation into browser-framework attribution", () => {
    const result = detectServerClient({
      userAgent: CHROME_UA,
      isAbuseListedIp: true,
    });

    expect(result.isLegitClient).toBe(false);
    expect(result.automation).toMatchObject({
      isAutomated: false,
      kind: "unknown",
      alternatives: [],
    });
  });
});

describe("request fingerprint helpers", () => {
  it("recognizes scripting and ordinary browser user agents", () => {
    expect(isScriptingUserAgent("curl/8.10.0")).toBe(true);
    expect(isScriptingUserAgent(CHROME_UA)).toBe(false);
    expect(isScriptingUserAgent(undefined)).toBe(false);
    expect(isScriptingUserAgent("MyHTTPXBrowser/1.0")).toBe(false);
    expect(isScriptingUserAgent("okhttpish/4.0")).toBe(false);
    expect(isScriptingUserAgent("JavaScript/1.0")).toBe(false);
  });

  it("detects conflicting Chromium client hints only when comparable", () => {
    expect(isClientHintsMismatch(undefined, '"Chromium";v="149"')).toBe(false);
    expect(isClientHintsMismatch(CHROME_UA, undefined)).toBe(false);
    expect(
      isClientHintsMismatch(
        "Mozilla/5.0 Firefox/128.0",
        '"Chromium";v="149"',
      ),
    ).toBe(false);
    expect(
      isClientHintsMismatch(CHROME_UA, '"Not A Brand";v="99"'),
    ).toBe(false);
    expect(
      isClientHintsMismatch(CHROME_UA, '"Chromium";v="121"'),
    ).toBe(false);
    expect(
      isClientHintsMismatch(CHROME_UA, '"Chromium";v="149"'),
    ).toBe(true);
    expect(
      isClientHintsMismatch(
        CHROME_UA,
        '"Chromium";v="121", "Google Chrome";v="149"',
      ),
    ).toBe(true);
  });

  it("compares HTTP and browser-reported User-Agents", () => {
    expect(isClientUserAgentMismatch(undefined, CHROME_UA)).toBe(false);
    expect(isClientUserAgentMismatch("", CHROME_UA)).toBe(false);
    expect(isClientUserAgentMismatch("   ", CHROME_UA)).toBe(false);
    expect(isClientUserAgentMismatch(CHROME_UA, undefined)).toBe(false);
    expect(isClientUserAgentMismatch(CHROME_UA, "   ")).toBe(false);
    expect(isClientUserAgentMismatch(` ${CHROME_UA} `, CHROME_UA)).toBe(false);
    expect(isClientUserAgentMismatch(CHROME_UA, "different-agent")).toBe(true);
  });

  it("flags conservative bot and automation User-Agent tokens", () => {
    expect(isBotUserAgent(undefined)).toBe(false);
    expect(isBotUserAgent(CHROME_UA)).toBe(false);
    expect(isBotUserAgent("Lightpanda/1.0")).toBe(true);
    expect(isBotUserAgent("MyLightpanda/1.0")).toBe(false);
    expect(isBotUserAgent("Mozilla/5.0 Googlebot/2.1")).toBe(true);
    expect(isBotUserAgent("Mozilla/5.0 Selenium/4.0")).toBe(true);
    expect(isBotUserAgent("Mozilla/5.0 HeadlessChrome/140.0.0.0")).toBe(true);
    expect(isBotUserAgent("AdsBot-Google (+http://www.google.com/adsbot.html)"))
      .toBe(true);
    expect(isBotUserAgent("Google-InspectionTool/1.0")).toBe(true);
    expect(isBotUserAgent("GoogleOther")).toBe(true);
    expect(isBotUserAgent("Wget/1.21.4")).toBe(true);
    expect(isBotUserAgent("Mozilla/5.0 NotGooglebot/1.0")).toBe(false);
    expect(isBotUserAgent("Mozilla/5.0 MySelenium/4.0")).toBe(false);

    expect(
      detectServerClient({ userAgent: "Mozilla/5.0 Googlebot/2.1" }),
    ).toMatchObject({
      isLegitClient: false,
      automation: { isAutomated: true, kind: "unknown", confidence: "high" },
      signals: expect.arrayContaining([
        expect.objectContaining({ id: "bot-user-agent", triggered: true }),
      ]),
    });
    expect(
      detectServerClient({ userAgent: "Mozilla/5.0 Selenium/4.0" }).automation
        .kind,
    ).toBe("selenium");
    expect(detectServerClient({ userAgent: "Lightpanda/1.0" })).toMatchObject({
      isLegitClient: false,
      automation: {
        isAutomated: true,
        kind: "lightpanda",
        confidence: "high",
        evidence: ["User-Agent claims lightpanda"],
      },
      signals: expect.arrayContaining([
        expect.objectContaining({ id: "bot-user-agent", triggered: true }),
      ]),
    });
    expect(detectServerClient({ userAgent: "Wget/1.21.4" })).toMatchObject({
      isLegitClient: false,
      automation: { isAutomated: true, kind: "unknown", confidence: "high" },
    });
    expect(
      detectServerClient({
        userAgent:
          "Mozilla/5.0 (X11; Linux x86_64) HeadlessChrome/140.0.0.0 Safari/537.36",
      }),
    ).toMatchObject({
      isLegitClient: false,
      automation: {
        isAutomated: true,
        kind: "browser-automation",
        confidence: "high",
      },
    });
  });

  it("scores only conclusive trusted-edge crawler spoofing verdicts", () => {
    for (const crawlerVerificationStatus of [undefined, "unverified"] as const) {
      const result = detectServerClient({ crawlerVerificationStatus });
      expect(
        result.signals.find(({ id }) => id === "crawler-identity-spoofed"),
      ).toMatchObject({ triggered: false });
      expect(result.isLegitClient).toBe(true);
      expect(result.context.crawlerVerificationStatus).toBe(
        crawlerVerificationStatus,
      );
    }

    const verified = detectServerClient({
      crawlerVerificationStatus: "verified",
    });
    expect(verified).toMatchObject({
      isLegitClient: true,
      suspicionScore: 0,
      automation: {
        isAutomated: true,
        kind: "unknown",
        confidence: "high",
        evidence: ["Trusted edge verified an automated crawler identity"],
      },
      context: { crawlerVerificationStatus: "verified" },
    });

    const verifiedGooglebot = detectServerClient({
      crawlerVerificationStatus: "verified",
      userAgent: "Mozilla/5.0 Googlebot/2.1",
    });
    expect(verifiedGooglebot.automation).toMatchObject({
      isAutomated: true,
      kind: "unknown",
      confidence: "high",
      evidence: expect.arrayContaining([
        "User-Agent claims crawler",
        "Trusted edge verified an automated crawler identity",
      ]),
    });

    const verifiedCurl = detectServerClient({
      crawlerVerificationStatus: "verified",
      userAgent: "curl/8.0.1",
    });
    expect(verifiedCurl.automation).toMatchObject({
      kind: "curl",
      confidence: "high",
      evidence: expect.arrayContaining([
        "User-Agent claims curl",
        "Trusted edge verified an automated crawler identity",
      ]),
    });

    const spoofed = detectServerClient({
      crawlerVerificationStatus: "spoofed",
    });
    expect(spoofed).toMatchObject({
      isLegitClient: false,
      confidence: "high",
      automation: {
        isAutomated: true,
        kind: "unknown",
        confidence: "high",
      },
      context: { crawlerVerificationStatus: "spoofed" },
    });
    expect(
      spoofed.signals.find(({ id }) => id === "crawler-identity-spoofed"),
    ).toMatchObject({ triggered: true, weight: 0.95, confidence: "high" });

    const spoofedSelenium = detectServerClient({
      crawlerVerificationStatus: "spoofed",
      userAgent: "Mozilla/5.0 Selenium/4.0",
    });
    expect(spoofedSelenium.automation).toMatchObject({
      kind: "selenium",
      confidence: "high",
      evidence: expect.arrayContaining([
        "User-Agent claims selenium",
        "Trusted edge conclusively rejected the claimed crawler identity",
      ]),
    });
  });

  it("compares Accept-Language with Navigator language values", () => {
    expect(isClientLanguageMismatch(undefined, "en-US", ["en-US"])).toBe(false);
    expect(isClientLanguageMismatch("en-US", undefined, undefined)).toBe(false);
    expect(isClientLanguageMismatch("en-US", "en-US", ["en-US", "en"])).toBe(false);
    expect(isClientLanguageMismatch("en-US", "sv-SE", ["en-US"])).toBe(true);
    expect(isClientLanguageMismatch("en-US", undefined, ["sv-SE"])).toBe(true);
    expect(isClientLanguageMismatch("en-US", undefined, ["en-US"])).toBe(false);
    expect(
      isClientLanguageMismatch(
        "en-US;q=0, sv-SE;q=0.7",
        "sv-SE",
        ["sv-SE"],
      ),
    ).toBe(false);
    expect(
      isClientLanguageMismatch(
        "en-US;q=0.2, sv-SE;q=1",
        "sv-SE",
        ["sv-SE", "en-US"],
      ),
    ).toBe(false);
    expect(
      isClientLanguageMismatch("*;q=1, sv-SE;q=0.8", "sv-SE", ["sv-SE"]),
    ).toBe(false);
    expect(
      isClientLanguageMismatch("*;q=1, sv-SE;q=0.8", "en-US", ["en-US"]),
    ).toBe(false);
    expect(
      isClientLanguageMismatch("*;q=0.2, sv-SE;q=0.8", "en-US", ["en-US"]),
    ).toBe(true);
    expect(
      isClientLanguageMismatch("en-US;q=0.000", "en-US", ["en-US"]),
    ).toBe(false);
    expect(isClientLanguageMismatch(" ;q=0", "en-US", ["en-US"])).toBe(false);
    expect(isClientLanguageMismatch("en-US;q=bogus", "en-US", ["en-US"])).toBe(false);
  });

  it.each([
    ["Mozilla/5.0 (Linux; Android 14)", "Linux armv8l"],
    ["Mozilla/5.0 (X11; CrOS x86_64)", "CrOS x86_64"],
    [CHROME_UA, "Win32"],
    ["Mozilla/5.0 (iPhone; CPU iPhone OS 17_0)", "iPhone"],
    ["Mozilla/5.0 (Macintosh; Intel Mac OS X 14_0)", "MacIntel"],
    ["Mozilla/5.0 (X11; Linux x86_64)", "Linux x86_64"],
  ])("accepts compatible client platform %#", (userAgent, platform) => {
    expect(isClientPlatformMismatch(userAgent, platform, undefined)).toBe(false);
  });

  it("compares JS and Client Hints platform claims with the UA", () => {
    expect(isClientPlatformMismatch(undefined, "Win32", '"Windows"')).toBe(false);
    expect(isClientPlatformMismatch("custom-agent", "Win32", '"Windows"')).toBe(false);
    expect(isClientPlatformMismatch(CHROME_UA, undefined, undefined)).toBe(false);
    expect(isClientPlatformMismatch(CHROME_UA, "Linux", undefined)).toBe(true);
    expect(isClientPlatformMismatch(CHROME_UA, undefined, '"Linux"')).toBe(true);
    expect(isClientPlatformMismatch(CHROME_UA, "unknown", '"Windows"')).toBe(false);
    expect(isClientPlatformMismatch(CHROME_UA, "Win32", '"unknown"')).toBe(false);
    expect(isClientPlatformMismatch(CHROME_UA, "Darwin", '"Windows"')).toBe(false);
    expect(isClientPlatformMismatch(CHROME_UA, "", undefined)).toBe(false);
    expect(isClientPlatformMismatch(CHROME_UA, undefined, "")).toBe(false);
    expect(isClientPlatformMismatch(CHROME_UA, " Win32 ", ' "Windows" ')).toBe(false);
    expect(
      isClientPlatformMismatch(
        "Mozilla/5.0 (Linux; Android 14)",
        "Android",
        undefined,
      ),
    ).toBe(false);
    expect(
      isClientPlatformMismatch(
        "Mozilla/5.0 (X11; CrOS x86_64)",
        "Chrome OS",
        undefined,
      ),
    ).toBe(false);
    expect(
      isClientPlatformMismatch(
        "Mozilla/5.0 (X11; CrOS x86_64)",
        "Linux x86_64",
        undefined,
      ),
    ).toBe(false);
    expect(
      isClientPlatformMismatch(
        "Mozilla/5.0 (X11; CrOS x86_64)",
        undefined,
        '"Linux"',
      ),
    ).toBe(true);
    expect(
      isClientPlatformMismatch(
        "Mozilla/5.0 (iPad; CPU OS 17_0)",
        "iOS",
        undefined,
      ),
    ).toBe(false);
    expect(
      isClientPlatformMismatch(
        "Mozilla/5.0 (iPad; CPU OS 17_0)",
        "MacIntel",
        undefined,
      ),
    ).toBe(false);
    expect(
      isClientPlatformMismatch(
        "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_0)",
        "macOS",
        undefined,
      ),
    ).toBe(false);
  });

  it("compares sec-ch-ua-mobile with the User-Agent", () => {
    expect(isClientHintsMobileMismatch(undefined, "?0")).toBe(false);
    expect(isClientHintsMobileMismatch(CHROME_UA, undefined)).toBe(false);
    expect(isClientHintsMobileMismatch(CHROME_UA, "invalid")).toBe(false);
    expect(isClientHintsMobileMismatch(CHROME_UA, "?0")).toBe(false);
    expect(isClientHintsMobileMismatch(CHROME_UA, " ?1 ")).toBe(true);
    expect(
      isClientHintsMobileMismatch(
        "Mozilla/5.0 (Linux; Android 14) Chrome/121 Mobile",
        "?1",
      ),
    ).toBe(false);
    expect(
      isClientHintsMobileMismatch(
        "Mozilla/5.0 (iPhone; CPU iPhone OS 17_0) Mobile",
        "?0",
      ),
    ).toBe(true);
    expect(
      isClientHintsMobileMismatch(
        "Mozilla/5.0 (Linux; Android 14) Chrome/121 Safari/537.36",
        "?0",
      ),
    ).toBe(false);
  });

  it("scores and preserves cross-layer request claims", () => {
    const result = detectServerClient({
      userAgent: CHROME_UA,
      clientUserAgent: "different-agent",
      acceptLanguage: "en-US,en;q=0.9",
      clientLanguage: "sv-SE",
      clientLanguages: ["sv-SE"],
      clientPlatform: "Linux x86_64",
      secChUaPlatform: '"Linux"',
      secChUaMobile: "?1",
    });

    expect(result.isLegitClient).toBe(false);
    expect(result.signals).toEqual(
      expect.arrayContaining([
        expect.objectContaining({ id: "client-user-agent-mismatch", triggered: true }),
        expect.objectContaining({ id: "client-language-mismatch", triggered: true }),
        expect.objectContaining({ id: "client-platform-mismatch", triggered: true }),
        expect.objectContaining({ id: "client-hints-mobile-mismatch", triggered: true }),
      ]),
    );
    expect(result.context).toMatchObject({
      clientUserAgent: "different-agent",
      clientLanguage: "sv-SE",
      clientLanguages: ["sv-SE"],
      clientPlatform: "Linux x86_64",
      secChUaPlatform: '"Linux"',
      secChUaMobile: "?1",
    });
  });

  it("optionally requires all Fetch Metadata headers for browser UAs", () => {
    const complete = {
      userAgent: CHROME_UA,
      acceptLanguage: "en-US,en;q=0.9",
      tlsFingerprintType: "ja4" as const,
      secFetchSite: "none",
      secFetchMode: "navigate",
      secFetchDest: "document",
    };

    expect(isMissingBrowserHeaders(complete, false)).toBe(false);
    expect(isMissingBrowserHeaders({ userAgent: "curl/8.0" }, true)).toBe(false);
    expect(isMissingBrowserHeaders({ userAgent: CHROME_UA }, true)).toBe(true);
    expect(isMissingBrowserHeaders(complete, true)).toBe(false);
    expect(detectServerClient(complete).context).toMatchObject({
      secFetchSite: "none",
      secFetchMode: "navigate",
      secFetchDest: "document",
      acceptLanguage: "en-US,en;q=0.9",
      tlsFingerprintType: "ja4",
    });
    expect(
      isMissingBrowserHeaders({ ...complete, secFetchSite: undefined }, true),
    ).toBe(true);
    expect(
      isMissingBrowserHeaders({ ...complete, secFetchMode: undefined }, true),
    ).toBe(true);
    expect(
      isMissingBrowserHeaders({ ...complete, secFetchDest: undefined }, true),
    ).toBe(true);
  });
});

describe("server scoring helpers", () => {
  const mediumSignal = {
    id: "medium",
    description: "medium",
    triggered: true,
    weight: 0.4,
    confidence: "medium" as const,
    score: 0.4,
  };
  const highSignal = {
    id: "high",
    description: "high",
    triggered: true,
    weight: 0.2,
    confidence: "high" as const,
    score: 0.2,
  };

  it("aggregates empty and triggered signal sets", () => {
    expect(aggregateServerSuspicionScore([])).toBe(0);
    expect(
      aggregateServerSuspicionScore([
        { ...mediumSignal, triggered: false, score: 0 },
      ]),
    ).toBe(0);
    expect(
      aggregateServerSuspicionScore([mediumSignal, highSignal]),
    ).toBeCloseTo(0.52);
  });

  it("resolves low, medium, and high confidence verdicts", () => {
    expect(resolveServerConfidence([], 0)).toBe("low");
    expect(resolveServerConfidence([mediumSignal], 0.4)).toBe("medium");
    expect(resolveServerConfidence([], 0.72)).toBe("high");
    expect(resolveServerConfidence([highSignal], 0.2)).toBe("high");
  });

  it("builds descriptions and confidences for custom TLS matches", () => {
    const signals = buildServerSignals(
      {
        tlsFingerprint: "custom-prefix-extra",
        userAgent: CHROME_UA,
      },
      { suspiciousTlsFingerprints: ["custom-prefix"] },
    );
    const known = signals.find((signal) => signal.id === "known-suspicious-tls");

    expect(known).toMatchObject({
      triggered: true,
      confidence: "high",
      description: "TLS fingerprint matches Custom suspicious TLS fingerprint",
    });
  });

  it("scores caller-supplied family-labelled TLS entries", () => {
    const fingerprint = "e7d705a3286e19ea42f587b344ee6865";
    const result = detectServerClient(
      { tlsFingerprint: fingerprint, userAgent: CHROME_UA },
      {
        suspiciousTlsFingerprintEntries: [
          {
            id: "trusted-curl-ja3",
            label: "Trusted curl JA3",
            hash: fingerprint,
            families: ["curl"],
            confidence: "low",
          },
        ],
      },
    );

    expect(result.signals).toEqual(
      expect.arrayContaining([
        expect.objectContaining({
          id: "known-suspicious-tls",
          triggered: true,
          confidence: "low",
        }),
        expect.objectContaining({
          id: "tls-user-agent-mismatch",
          triggered: true,
          confidence: "low",
        }),
      ]),
    );
  });

  it("uses a general scripting TLS family as attribution corroboration", () => {
    const fingerprint = "e7d705a3286e19ea42f587b344ee6865";
    const result = detectServerClient(
      { tlsFingerprint: fingerprint, userAgent: "curl/8.0.1" },
      {
        suspiciousTlsFingerprintEntries: [
          {
            id: "trusted-scripting-ja3",
            label: "Trusted scripting JA3",
            hash: fingerprint,
            families: ["scripting"],
            confidence: "high",
          },
        ],
      },
    );

    expect(result.automation.evidence).toContain(
      "TLS fingerprint is compatible with curl",
    );
  });

  it("corroborates HeadlessChrome attribution with a structured JA4 entry", () => {
    const result = detectServerClient(
      {
        tlsFingerprint: "t13d1516h2_headless",
        tlsFingerprintType: "ja4",
        userAgent:
          "Mozilla/5.0 (X11; Linux x86_64) HeadlessChrome/140.0.0.0 Safari/537.36",
      },
      {
        suspiciousTlsFingerprintEntries: [
          {
            id: "trusted-headless-ja4",
            label: "Trusted headless JA4",
            fingerprintType: "ja4",
            prefix: "t13d1516h2_",
            families: ["chrome-headless"],
            confidence: "high",
          },
        ],
      },
    );

    expect(result.automation).toMatchObject({
      kind: "browser-automation",
      evidence: expect.arrayContaining([
        "User-Agent claims browser-automation",
        "TLS fingerprint is compatible with chrome-headless",
      ]),
      alternatives: ["patchright", "playwright", "puppeteer", "selenium"],
    });
  });
});

describe("TLS helpers", () => {
  const TOR_HASH = "e7d705a3286e19ea42f587b344ee6865";

  it("normalizes and classifies user agents", () => {
    expect(normalizeTlsFingerprint(` ${TOR_HASH.toUpperCase()} `)).toBe(
      TOR_HASH,
    );
    expect(getUserAgentFamily(undefined)).toBe("unknown");
    expect(getUserAgentFamily("curl/8.0.1")).toBe("curl");
    expect(getUserAgentFamily("python-requests/2.31.0")).toBe("python");
    expect(getUserAgentFamily("HeadlessChrome/121.0.0.0")).toBe(
      "chrome-headless",
    );
    expect(getUserAgentFamily("Edg/121.0.0.0")).toBe("edge");
    expect(getUserAgentFamily(CHROME_UA)).toBe("chrome");
    expect(getUserAgentFamily("Firefox/128.0")).toBe("firefox");
    expect(getUserAgentFamily("Version/17.0 Safari/605.1.15")).toBe("safari");
    expect(getUserAgentFamily("Go-http-client/2.0")).toBe("go");
    expect(getUserAgentFamily("okhttp/4.12.0")).toBe("java");
    expect(getUserAgentFamily("Java-http-client/17.0.13")).toBe("java");
    expect(getUserAgentFamily("Java/1.8.0_202")).toBe("java");
    expect(getUserAgentFamily("Java-http-client/17evil")).toBe("unknown");
    expect(getUserAgentFamily("unknown-client")).toBe("unknown");
    expect(isBrowserLikeUserAgent(CHROME_UA)).toBe(true);
    expect(isBrowserLikeUserAgent("curl/8.0.1")).toBe(false);
  });

  it("finds known, custom, and absent TLS fingerprint entries", () => {
    KNOWN_SUSPICIOUS_TLS_FINGERPRINTS.push({
      id: "test-known-hash",
      label: "Test-only known hash",
      hash: TOR_HASH,
      families: ["scripting"],
      confidence: "medium",
    });
    try {
      expect(findTlsFingerprintEntry(TOR_HASH)?.id).toBe("test-known-hash");
      expect(isKnownSuspiciousTlsFingerprint(TOR_HASH)).toBe(true);
      expect(findTlsFingerprintEntry(TOR_HASH, [], "ja4")).toBeUndefined();
      expect(isKnownSuspiciousTlsFingerprint(TOR_HASH, [], "ja4")).toBe(false);
    } finally {
      KNOWN_SUSPICIOUS_TLS_FINGERPRINTS.pop();
    }
    expect(findTlsFingerprintEntry("custom-hash-extra", ["custom-hash"])?.id).toBe(
      "custom",
    );
    expect(findTlsFingerprintEntry("anything", [""])).toBeUndefined();
    expect(findTlsFingerprintEntry("anything", ["   "])).toBeUndefined();
    expect(findTlsFingerprintEntry("missing")).toBeUndefined();
    expect(isKnownSuspiciousTlsFingerprint(undefined)).toBe(false);
    expect(
      findTlsFingerprintEntry("custom-ja4-extra", ["custom-ja4"], "ja4")?.id,
    ).toBe("custom");
  });

  it("matches known TLS fingerprint prefixes", () => {
    KNOWN_SUSPICIOUS_TLS_FINGERPRINTS.push({
      id: "raw-ja3-prefix",
      label: "Raw JA3 prefix",
      prefix: "771,",
      families: ["scripting"],
      confidence: "medium",
    });

    try {
      expect(findTlsFingerprintEntry("771,4865-4866")?.id).toBe(
        "raw-ja3-prefix",
      );
    } finally {
      KNOWN_SUSPICIOUS_TLS_FINGERPRINTS.pop();
    }
  });

  it("matches caller-supplied family-labelled JA4 entries", () => {
    const entry = {
      id: "custom",
      label: "Trusted curl JA4",
      fingerprintType: "ja4" as const,
      prefix: "t13d1516h2_",
      families: ["curl" as const],
      confidence: "high" as const,
    };

    expect(
      findTlsFingerprintEntry(
        "t13d1516h2_example",
        [],
        "ja4",
        [entry],
      ),
    ).toBe(entry);
    expect(
      isKnownSuspiciousTlsFingerprint(
        "t13d1516h2_example",
        [],
        "ja4",
        [entry],
      ),
    ).toBe(true);
    expect(
      isTlsUserAgentMismatch(
        "t13d1516h2_example",
        CHROME_UA,
        [],
        "ja4",
        [entry],
      ),
    ).toBe(true);
  });

  it("ignores blank hashes and prefixes in structured entries", () => {
    const blankEntries = [
      {
        id: "blank-hash",
        label: "Blank hash",
        hash: "   ",
        families: ["scripting" as const],
        confidence: "low" as const,
      },
      {
        id: "blank-prefix",
        label: "Blank prefix",
        prefix: "   ",
        families: ["scripting" as const],
        confidence: "low" as const,
      },
    ];

    expect(
      findTlsFingerprintEntry("any-real-fingerprint", [], "ja3", blankEntries),
    ).toBeUndefined();
  });

  it("detects and ignores TLS/user-agent mismatches appropriately", () => {
    KNOWN_SUSPICIOUS_TLS_FINGERPRINTS.push({
      id: "test-scripting",
      label: "Test-only scripting fingerprint",
      hash: TOR_HASH,
      families: ["scripting"],
      confidence: "medium",
    });
    try {
      expect(isTlsUserAgentMismatch(undefined, CHROME_UA)).toBe(false);
      expect(isTlsUserAgentMismatch(TOR_HASH, undefined)).toBe(false);
      expect(isTlsUserAgentMismatch("missing", CHROME_UA)).toBe(false);
      expect(isTlsUserAgentMismatch(TOR_HASH, "unknown-client")).toBe(false);
      expect(isTlsUserAgentMismatch(TOR_HASH, CHROME_UA)).toBe(true);
      expect(isTlsUserAgentMismatch(TOR_HASH, CHROME_UA, [], "ja4")).toBe(false);
      expect(isTlsUserAgentMismatch(TOR_HASH, "curl/8.0.1")).toBe(false);
    } finally {
      KNOWN_SUSPICIOUS_TLS_FINGERPRINTS.pop();
    }
    expect(
      isTlsUserAgentMismatch("custom-value", CHROME_UA, ["custom-value"]),
    ).toBe(false);
  });

  it("detects missing TLS fingerprints only when required for browser UAs", () => {
    expect(isMissingTlsFingerprint(undefined, CHROME_UA, false)).toBe(false);
    expect(isMissingTlsFingerprint("abc", CHROME_UA, true)).toBe(false);
    expect(isMissingTlsFingerprint(undefined, "curl/8.0.1", true)).toBe(false);
    expect(isMissingTlsFingerprint(undefined, CHROME_UA, true)).toBe(true);
  });

  it("validates JA3 hash format", () => {
    expect(isValidJa3Hash(TOR_HASH)).toBe(true);
    expect(isValidJa3Hash(` ${TOR_HASH.toUpperCase()} `)).toBe(true);
    expect(isValidJa3Hash("3b5074b1b5d032e5620f6fbd716347afd")).toBe(false); // 33 chars
    expect(isValidJa3Hash("b2114619")).toBe(false); // too short
    expect(isValidJa3Hash("771,4865-4866-4867")).toBe(false); // raw JA3 string
    expect(isValidJa3Hash("g2114619bfb604579bbb31b673619900")).toBe(false); // non-hex
  });

  it("ships only well-formed hash/prefix fingerprint entries", () => {
    expect(KNOWN_SUSPICIOUS_TLS_FINGERPRINTS).toEqual([]);
    for (const entry of KNOWN_SUSPICIOUS_TLS_FINGERPRINTS) {
      const hasValidHash = entry.hash !== undefined && isValidJa3Hash(entry.hash);
      const hasPrefix = typeof entry.prefix === "string" && entry.prefix.length > 0;

      expect(
        hasValidHash || hasPrefix,
        `entry ${entry.id} must have a 32-hex hash or a prefix`,
      ).toBe(true);
    }
  });
});

describe("timezone helpers", () => {
  it("parses UTC, signed, and invalid timezone offsets", () => {
    expect(getTimezoneOffsetMinutes("UTC")).toBe(0);
    expect(
      getTimezoneOffsetMinutes(
        "Asia/Kathmandu",
        new Date("2026-01-01T00:00:00Z"),
      ),
    ).toBe(345);
    expect(getTimezoneOffsetMinutes("Not/AZone")).toBeNull();
  });

  it("handles formatter output without numeric offsets", () => {
    const formatter = vi.spyOn(Intl, "DateTimeFormat");

    try {
      formatter.mockImplementationOnce(
        () =>
          ({
            formatToParts: () => [{ type: "literal", value: "no offset" }],
          }) as unknown as Intl.DateTimeFormat,
      );
      formatter.mockImplementationOnce(
        () =>
          ({
            formatToParts: () => [{ type: "timeZoneName", value: "GMT" }],
          }) as unknown as Intl.DateTimeFormat,
      );
      formatter.mockImplementationOnce(
        () =>
          ({
            formatToParts: () => [{ type: "timeZoneName", value: "PST" }],
          }) as unknown as Intl.DateTimeFormat,
      );

      expect(getTimezoneOffsetMinutes("UTC")).toBeNull();
      expect(getTimezoneOffsetMinutes("UTC")).toBe(0);
      expect(getTimezoneOffsetMinutes("UTC")).toBeNull();
    } finally {
      formatter.mockRestore();
    }
  });

  it("handles timezone mismatch false paths", () => {
    expect(isTimezoneMismatch(undefined, "UTC")).toBe(false);
    expect(isTimezoneMismatch("UTC", undefined)).toBe(false);
    expect(isTimezoneMismatch("UTC", "UTC")).toBe(false);
    expect(isTimezoneMismatch("Not/AZone", "UTC")).toBe(false);
    expect(isTimezoneMismatch("UTC", "Not/AZone")).toBe(false);
    expect(isTimezoneMismatch("UTC", "Europe/Berlin", 120)).toBe(false);
  });

  it("checks datacenter/browser mismatch inputs", () => {
    expect(isDatacenterBrowserMismatch(false, CHROME_UA)).toBe(false);
    expect(isDatacenterBrowserMismatch(true, undefined)).toBe(false);
    expect(isDatacenterBrowserMismatch(true, "curl/8.0.1")).toBe(false);
    expect(isDatacenterBrowserMismatch(true, CHROME_UA)).toBe(true);
  });
});

describe("isAcceptLanguageGeoMismatch", () => {
  it("flags a region mismatch", () => {
    expect(isAcceptLanguageGeoMismatch("en-GB,en;q=0.9", "US")).toBe(true);
  });

  it("passes when a region matches the GeoIP country", () => {
    // Arrange
    const acceptLanguages = [
      "en-US,en;q=0.9",
      "fr-FR,en-US;q=0.8",
      "en_US,en;q=0.9",
    ];

    // Act
    const results = acceptLanguages.map((header) =>
      isAcceptLanguageGeoMismatch(header, "US"),
    );

    // Assert
    expect(results).toEqual([false, false, false]);
  });

  it("ignores unacceptable or invalid q-value entries", () => {
    // Arrange
    const acceptLanguages = [
      "en-US;q=0,fr-FR;q=1",
      "en-US;q=bogus,fr-FR",
      "en-US;q=0.000,fr-FR;q=1.000",
      "en-US;q=0.1234,fr-FR",
      "en-US;q=0,*;q=0",
      "fr-FR,*;q=0",
      "en-US;Q=0,fr-FR",
      "fr-FR,en-US;q=0.001",
    ];

    // Act
    const results = acceptLanguages.map((header) =>
      isAcceptLanguageGeoMismatch(header, "US"),
    );

    // Assert
    expect(results).toEqual([true, true, true, true, false, true, true, false]);
  });

  it("does not flag region-less language tags", () => {
    expect(isAcceptLanguageGeoMismatch("en", "US")).toBe(false);
    expect(isAcceptLanguageGeoMismatch("en,fr;q=0.8", "DE")).toBe(false);
  });

  it("handles script subtags like zh-Hant-TW", () => {
    expect(isAcceptLanguageGeoMismatch("zh-Hant-TW", "TW")).toBe(false);
    expect(isAcceptLanguageGeoMismatch("zh-Hant-TW", "US")).toBe(true);
  });

  it("ignores extension, private-use, numeric, and invalid regions", () => {
    // Arrange
    const acceptLanguages = ["en-u-ca-gregory", "en-x-us", "es-419", "bogus-@@"];

    // Act
    const results = acceptLanguages.map((header) =>
      isAcceptLanguageGeoMismatch(header, "US"),
    );

    // Assert
    expect(results).toEqual([false, false, false, false]);
  });

  it("treats wildcard as a pass", () => {
    expect(isAcceptLanguageGeoMismatch("*", "US")).toBe(false);
  });
});

describe("enrichServerContext", () => {
  let dataDir: string;

  beforeEach(() => {
    resetIpListCheckerCache();
    dataDir = createFixtureDataDir();
  });

  it("enriches context from client IP and blocklists", async () => {
    const enriched = await enrichServerContext(
      { clientIp: "3.0.0.1" },
      { dataDir, lookupGeo: false },
    );

    expect(enriched.isDatacenterIp).toBe(true);
    expect(enriched.datacenterProvider).toBe("Amazon AWS");
  });

  it("fills geo fields from doc999tor-fast-geoip", async () => {
    const enriched = await enrichServerContext(
      { clientIp: "8.8.8.8" },
      { dataDir, checkIpLists: false },
    );

    expect(enriched.ipCountry).toBe("US");
    expect(enriched.ipTimezone).toBeTruthy();
  });
});

describe("self-declared clients and missing headers", () => {
  it.each([
    "node",
    "undici",
    "undici/6.21.0",
    "Deno/2.1.4",
    "axios/1.7.0-beta.1",
    "Scrapy/2.11.2 (+https://scrapy.org)",
    "lwp-request/6.72 libwww-perl/6.72",
    "meta-externalagent/1.1 (+https://developers.facebook.com/docs/sharing/webmasters/crawler)",
  ])("blocks %s", (userAgent) => {
    expect(isBotUserAgent(userAgent)).toBe(true);
    expect(detectServerClient({ userAgent }).isLegitClient).toBe(false);
  });

  it.each(["python-httpx/0.27.0", "httpx/0.27.0"])("attributes %s to Python", (userAgent) => {
    expect(detectServerClient({ userAgent }).automation.kind).toBe("python");
  });

  it.each([
    CHROME_UA,
    "Mozilla/5.0 (X11; Linux x86_64) node",
    "nodeapp",
    "MyAxios/1.0",
    "Denon/1.0",
  ])("does not match %s", (userAgent) => {
    expect(isBotUserAgent(userAgent)).toBe(false);
  });

  it("flags an absent User-Agent but not one the caller never collected", () => {
    expect(isMissingUserAgent({})).toBe(false);
    expect(isMissingUserAgent({ userAgent: CHROME_UA })).toBe(false);
    expect(isMissingUserAgent({ userAgent: " " })).toBe(true);
    expect(detectServerClient({ clientIp: "8.8.8.8" }).isLegitClient).toBe(true);
    expect(detectServerClient(contextFromHeaders(new Headers()))).toMatchObject({ isLegitClient: false, suspicionScore: 0.6 });
  });

  it("softly flags Chrome without Client Hints over HTTPS", () => {
    const context = { userAgent: CHROME_UA, isHttps: true };
    expect(isMissingClientHints(context)).toBe(true);
    expect(detectServerClient(context).suspicionScore).toBeCloseTo(0.3);
    expect(detectServerClient(context).isLegitClient).toBe(true);
    expect(isMissingClientHints({ ...context, secChUa: '"Chromium";v="121"' })).toBe(false);
    expect(isMissingClientHints({ userAgent: CHROME_UA })).toBe(false);
    expect(isMissingClientHints({ ...context, isHttps: false })).toBe(false);
    expect(isMissingClientHints({ isHttps: true })).toBe(false);
    // Measured in Chromium 153 and Opera GX: worker script requests never carry sec-ch-ua.
    expect(isMissingClientHints({ ...context, secFetchDest: "worker" })).toBe(false);
    expect(isMissingClientHints({ ...context, secFetchDest: "document" })).toBe(true);
    expect(isMissingClientHints({ ...context, userAgent: "Mozilla/5.0 (Linux; Android 14; Pixel 8; wv) Version/4.0 Chrome/121.0.0.0 Mobile Safari/537.36" })).toBe(false);
    expect(isMissingClientHints({ ...context, userAgent: "Mozilla/5.0 Chrome/88.0.0.0 Safari/537.36" })).toBe(false);
    expect(isMissingClientHints({ ...context, userAgent: "Mozilla/5.0 Firefox/128.0" })).toBe(false);
  });
});

describe("contextFromHeaders", () => {
  const values = {
    "User-Agent": CHROME_UA,
    "Accept-Language": "en-US",
    "Sec-CH-UA": '"Chromium";v="121"',
    "Sec-CH-UA-Platform": '"Windows"',
    "Sec-CH-UA-Mobile": "?0",
    "Sec-Fetch-Site": "none",
    "Sec-Fetch-Mode": "navigate",
    "Sec-Fetch-Dest": "document",
    "X-Forwarded-Proto": "https, http",
  };
  const expected = {
    userAgent: CHROME_UA,
    acceptLanguage: "en-US",
    secChUa: '"Chromium";v="121"',
    secChUaPlatform: '"Windows"',
    secChUaMobile: "?0",
    secFetchSite: "none",
    secFetchMode: "navigate",
    secFetchDest: "document",
    isHttps: true,
  };

  it("reads the same context from Fetch headers and plain objects", () => {
    expect(contextFromHeaders(new Headers(values))).toEqual(expected);
    expect(contextFromHeaders(values)).toEqual(expected);
  });

  it("joins repeated headers and ignores ones only infrastructure can vouch for", () => {
    const context = contextFromHeaders({
      "accept-language": ["sv", "en"],
      "x-forwarded-proto": "http",
      "x-forwarded-for": "1.2.3.4",
      "x-ja3-hash": "abc",
    });
    expect(context.acceptLanguage).toBe("sv, en");
    expect(context.isHttps).toBe(false);
    expect(context.clientIp).toBeUndefined();
    expect(context.tlsFingerprint).toBeUndefined();
  });
});

describe("buildRequestContext", () => {
  it("takes HTTPS from the proxy header first, then the request URL", () => {
    const build = (url: string, headers = {}) => buildRequestContext(new Request(url, { headers }), {}).isHttps;
    expect(build("https://example.com/")).toBe(true);
    expect(build("http://example.com/")).toBe(false);
    expect(build("http://example.com/", { "x-forwarded-proto": "https" })).toBe(true);
  });

  it("leaves the client IP unset when the proxy header is absent", () => {
    const context = buildRequestContext(new Request("http://example.com/"), { trustProxyHeader: "x-real-ip" });
    expect(context.clientIp).toBeUndefined();
  });
});

describe("IP parser, list loader, and cache edge cases", () => {
  it("rejects malformed IPv6 edge cases and handles zone-only input", () => {
    expect(parseIp("%eth0")).toBeNull();
    expect(parseIp("12345::1")).toBeNull();
    expect(parseIp("2001:db8::g")).toBeNull();
    expect(parseIp("1a!::1")).toBeNull();
    expect(parseIp("2001:db8::1:")).toBeNull();
    expect(parseIp("2001:db8:1:2:3:4:5:6:7")).toBeNull();
    expect(parseIp("::ffff:999.0.0.1")).toBeNull();
    expect(parseIp("64:ff9b::192.0.2.1")?.kind).toBe("ipv6");
    expect(parseIp("1:2:3:4:5:6:192.0.2.1")?.kind).toBe("ipv6");
    expect(parseIp(":192.0.2.1")).toBeNull();
  });

  it("handles IPv6 abuse entries, short CSV rows, and invalid CIDR prefixes", () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), "bs-ip-edge-"));
    try {
      fs.writeFileSync(
        path.join(dir, "abuse_ip_db_30d_ips.csv"),
        "2001:db8::9 # test v6\nnot-an-ip\n",
      );
      fs.writeFileSync(
        path.join(dir, "datacenter_asn_ranges.csv"),
        "single-col\nbad,198.51.100.1,X\n198.51.100.0,2001:db8::1,X\n198.51.100.0,198.51.100.255\n2001:db8:2::1,2001:db8:2::2,V6Hi\n2001:db8:0:0:2::1,2001:db8:0:0:2::2,W2Hi\n2001:db8:0:0:1::1,2001:db8:0:0:1::2,W2Lo\n2001:db8::1,2001:db8::2,V6\n2001:db8::1,2001:db8::1,V6Dup\n",
      );
      fs.writeFileSync(
        path.join(dir, "icloud_private_relay_ip_ranges.csv"),
        "192.0.2.0/\n192.0.2.0/33,US\nnot-an-ip/24,US\n::/129,US\n2001:db8::/ 128 ,SE,extra\n2001:db8:1::/64,US\n203.0.113.0/24\n",
      );
      const checker = createIpListChecker(dir);
      expect(checker.check("2001:db8::9").isAbuseListedIp).toBe(true);
      expect(checker.check("2001:db8::a").isAbuseListedIp).toBe(false);
      expect(checker.check("198.51.100.10")).toMatchObject({
        isDatacenterIp: true,
        datacenterProvider: "unknown",
      });
      expect(checker.check("2001:db8::").isIcloudPrivateRelay).toBe(true);
      expect(checker.check("203.0.113.5").isIcloudPrivateRelay).toBe(true);
      expect(checker.check("203.0.113.5").icloudRelayCountry).toBeUndefined();
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  it("evicts bounded timezone and locale caches cleanly", () => {
    for (let i = 0; i < 1030; i += 1) {
      getTimezoneOffsetMinutes(`Etc/FakeZone_${i}`);
      isAcceptLanguageGeoMismatch(`en-Latn-US-x-t${i}`, "US");
    }
    expect(getTimezoneOffsetMinutes("UTC")).toBe(0);
    expect(isAcceptLanguageGeoMismatch("en-US", "US")).toBe(false);
  });

  it("flags missing browser headers and TLS fingerprint through detectServerClient", () => {
    const result = detectServerClient(
      { userAgent: CHROME_UA, isHttps: true },
      { requireBrowserHeaders: true, requireTlsFingerprint: true },
    );
    const ids = result.signals.filter((s) => s.triggered).map((s) => s.id);
    expect(ids).toContain("missing-browser-headers");
    expect(ids).toContain("missing-tls-fingerprint");
  });
});
