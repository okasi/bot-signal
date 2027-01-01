import {
  isAcceptLanguageGeoMismatch,
  isDatacenterBrowserMismatch,
  isTimezoneMismatch,
} from "./timezone.js";
import {
  findTlsFingerprintEntry,
  getUserAgentFamily,
  isBrowserLikeUaFamily,
  isBrowserLikeUserAgent,
  isTlsEntryMismatchForFamily,
} from "./tls.js";
import type { TlsFingerprintEntry, UserAgentFamily } from "./tls.js";
import type {
  ConfidenceLevel,
  ServerClientContext,
  ServerDetectorOptions,
  ServerSignal,
} from "./types.js";
import { isBotUserAgent } from "../userAgent.js";

function createSignal(
  id: string,
  description: string,
  triggered: boolean,
  weight: number,
  confidence: ConfidenceLevel,
): ServerSignal {
  return {
    id,
    description,
    triggered,
    weight,
    confidence,
    score: triggered ? weight : 0,
  };
}

/**
 * Explicit scripting-library User-Agent (curl, Python, Go, or Java).
 * @internal
 */
export function isScriptingUserAgent(userAgent: string | undefined): boolean {
  const family = getUserAgentFamily(userAgent);
  return ["curl", "python", "go", "java"].includes(family);
}

function isClientHintsMismatchForFamily(
  userAgent: string | undefined,
  secChUa: string | undefined,
  family: UserAgentFamily,
): boolean {
  if (!userAgent || !secChUa) {
    return false;
  }

  if (family !== "chrome" && family !== "chrome-headless" && family !== "edge") {
    return false;
  }

  const uaMajor = userAgent.match(/(?:Chrome|Chromium)\/(\d+)/)?.[1];
  const hintMajors = Array.from(
    secChUa.matchAll(/"(?:Chromium|Google Chrome|Microsoft Edge)";v="(\d+)/gi),
    (match) => match[1],
  );

  return Boolean(
    uaMajor &&
      hintMajors.length > 0 &&
      hintMajors.some((hintMajor) => hintMajor !== uaMajor),
  );
}

/**
 * Chromium UA version disagrees with the `sec-ch-ua` brand/version header.
 * @internal
 */
export function isClientHintsMismatch(
  userAgent: string | undefined,
  secChUa: string | undefined,
): boolean {
  if (!userAgent || !secChUa) {
    return false;
  }

  return isClientHintsMismatchForFamily(
    userAgent,
    secChUa,
    getUserAgentFamily(userAgent),
  );
}

/**
 * The request had no User-Agent. A context without the `userAgent` property
 * means the caller did not collect it, which says nothing about the client.
 */
export function isMissingUserAgent(context: ServerClientContext): boolean {
  return "userAgent" in context && !context.userAgent?.trim();
}

/** Chrome sends low-entropy Client Hints by default since version 89. */
const FIRST_CHROME_WITH_CLIENT_HINTS = 89;

/**
 * Chromium UA without `sec-ch-ua` on a request known to use HTTPS. Worker
 * script requests are exempt because real Chromium omits the header there, and
 * so are WebViews, whose host apps often replace the User-Agent.
 */
export function isMissingClientHints(context: ServerClientContext): boolean {
  const { userAgent, secChUa, secFetchDest, isHttps } = context;
  if (!isHttps || !userAgent || secChUa?.trim() || /;\s*wv\)/.test(userAgent)) {
    return false;
  }
  if (/^(?:worker|sharedworker|serviceworker)$/.test(secFetchDest ?? "")) {
    return false;
  }
  const major = userAgent.match(/(?:^|\s)Chrome\/(\d+)/)?.[1];
  return Number(major) >= FIRST_CHROME_WITH_CLIENT_HINTS;
}

/** HTTP User-Agent disagrees with the value observed by browser JavaScript. */
export function isClientUserAgentMismatch(
  userAgent: string | undefined,
  clientUserAgent: string | undefined,
): boolean {
  const normalizedUserAgent = userAgent?.trim();
  const normalizedClientUserAgent = clientUserAgent?.trim();
  return Boolean(
    normalizedUserAgent &&
      normalizedClientUserAgent &&
      normalizedUserAgent !== normalizedClientUserAgent,
  );
}

function firstAcceptedLanguage(acceptLanguage: string): string | undefined {
  let preferred: string | undefined;
  let preferredQuality = -1;
  let wildcardQuality = -1;

  for (const part of acceptLanguage.split(",")) {
    const [language, ...parameters] = part.trim().split(";");
    const normalizedLanguage = language?.trim().toLowerCase();
    if (!normalizedLanguage) {
      continue;
    }

    const qualityParameter = parameters.find((parameter) =>
      /^q=/i.test(parameter.trim()),
    );
    const qualityMatch = qualityParameter
      ?.trim()
      .match(/^q=(0(?:\.\d{0,3})?|1(?:\.0{0,3})?)$/i);
    if (qualityParameter && !qualityMatch) {
      continue;
    }

    const quality = qualityMatch ? Number(qualityMatch[1]) : 1;
    if (normalizedLanguage === "*") {
      wildcardQuality = Math.max(wildcardQuality, quality);
      continue;
    }
    if (quality > 0 && quality > preferredQuality) {
      preferred = normalizedLanguage;
      preferredQuality = quality;
    }
  }

  return wildcardQuality >= preferredQuality ? undefined : preferred;
}

/** Accept-Language's preferred value disagrees with Navigator language data. */
export function isClientLanguageMismatch(
  acceptLanguage: string | undefined,
  clientLanguage: string | undefined,
  clientLanguages: string[] | undefined,
): boolean {
  if (!acceptLanguage || (!clientLanguage && !clientLanguages?.length)) {
    return false;
  }

  const preferred = firstAcceptedLanguage(acceptLanguage);
  if (!preferred) {
    return false;
  }

  return Boolean(
    (clientLanguage && clientLanguage.toLowerCase() !== preferred) ||
      (clientLanguages?.[0] && clientLanguages[0].toLowerCase() !== preferred),
  );
}

function claimedPlatform(userAgent: string): string | undefined {
  if (/Android/i.test(userAgent)) return "android";
  if (/CrOS/i.test(userAgent)) return "chrome os";
  if (/Windows/i.test(userAgent)) return "windows";
  if (/(?:iPhone|iPad|iPod)/i.test(userAgent)) return "ios";
  if (/(?:Macintosh|Mac OS X)/i.test(userAgent)) return "macos";
  if (/Linux/i.test(userAgent)) return "linux";
  return undefined;
}

function normalizePlatform(platform: string): string | undefined {
  const value = platform.trim().replace(/^"|"$/g, "").toLowerCase();
  if (/^android(?:\b|$)/.test(value)) return "android";
  if (/^(?:cros|chrome os)(?:\b|$)/.test(value)) return "chrome os";
  if (/^(?:windows|win(?:16|32|64|ce)?)(?:\b|$)/.test(value)) {
    return "windows";
  }
  if (/^(?:iphone|ipad|ipod|ios)(?:\b|$)/.test(value)) return "ios";
  if (/^(?:mac(?:intel|ppc)?|macos|mac os)(?:\b|$)/.test(value)) {
    return "macos";
  }
  if (/^linux(?:\b|$)/.test(value)) return "linux";
  return undefined;
}

function platformMatches(
  actual: string | undefined,
  expected: string,
  allowLegacyAliases: boolean,
): boolean {
  return actual === undefined ||
    actual === expected ||
    (allowLegacyAliases && expected === "android" && actual === "linux") ||
    (allowLegacyAliases && expected === "chrome os" && actual === "linux") ||
    (allowLegacyAliases && expected === "ios" && actual === "macos");
}

/** UA operating-system claim conflicts with JS platform or Client Hints. */
export function isClientPlatformMismatch(
  userAgent: string | undefined,
  clientPlatform: string | undefined,
  secChUaPlatform: string | undefined,
): boolean {
  if (!userAgent) {
    return false;
  }

  const expected = claimedPlatform(userAgent);
  if (!expected) {
    return false;
  }

  const client = clientPlatform ? normalizePlatform(clientPlatform) : undefined;
  const hint = secChUaPlatform
    ? normalizePlatform(secChUaPlatform)
    : undefined;
  return !platformMatches(client, expected, true) ||
    !platformMatches(hint, expected, false);
}

/** sec-ch-ua-mobile conflicts with the User-Agent's mobile claim. */
export function isClientHintsMobileMismatch(
  userAgent: string | undefined,
  secChUaMobile: string | undefined,
): boolean {
  if (!userAgent || !secChUaMobile || !/^\?[01]$/.test(secChUaMobile.trim())) {
    return false;
  }

  return (secChUaMobile.trim() === "?1") !==
    /(?:Mobi|iPhone|iPod)/i.test(userAgent);
}

/**
 * Browser UA missing one or more Fetch Metadata headers, when explicitly required.
 * @internal
 */
export function isMissingBrowserHeaders(
  context: ServerClientContext,
  requireBrowserHeaders: boolean,
): boolean {
  return (
    requireBrowserHeaders &&
    isBrowserLikeUserAgent(context.userAgent) &&
    (!context.secFetchSite || !context.secFetchMode || !context.secFetchDest)
  );
}

/** @internal */
export interface ServerSignalsEvaluation {
  signals: ServerSignal[];
  uaFamily: UserAgentFamily;
  suspiciousTlsEntry: TlsFingerprintEntry | undefined;
}

/**
 * Evaluates every server-side heuristic while sharing parsed UA family and
 * matched TLS fingerprint entry with `detectServerClient`.
 * @internal
 */
export function buildServerSignalsWithMeta(
  context: ServerClientContext,
  options: ServerDetectorOptions = {},
): ServerSignalsEvaluation {
  const timezoneToleranceMinutes = options.timezoneToleranceMinutes ?? 60;
  const suspiciousTlsFingerprints = options.suspiciousTlsFingerprints ?? [];
  const suspiciousTlsFingerprintEntries =
    options.suspiciousTlsFingerprintEntries ?? [];
  const requireTlsFingerprint = options.requireTlsFingerprint ?? false;
  const requireBrowserHeaders = options.requireBrowserHeaders ?? false;
  const uaFamily = getUserAgentFamily(context.userAgent);
  const isBrowserUa = isBrowserLikeUaFamily(uaFamily);
  const isScripting =
    uaFamily === "curl" ||
    uaFamily === "python" ||
    uaFamily === "go" ||
    uaFamily === "java";
  const suspiciousTlsEntry = context.tlsFingerprint
    ? findTlsFingerprintEntry(
        context.tlsFingerprint,
        suspiciousTlsFingerprints,
        context.tlsFingerprintType,
        suspiciousTlsFingerprintEntries,
      )
    : undefined;
  const tlsUaMismatch = isTlsEntryMismatchForFamily(
    suspiciousTlsEntry,
    uaFamily,
    suspiciousTlsFingerprintEntries,
  );

  const signals: ServerSignal[] = [
    createSignal(
      "scripting-user-agent",
      "User-Agent claims a scripting HTTP client",
      isScripting,
      0.75,
      "medium",
    ),
    createSignal(
      "bot-user-agent",
      "User-Agent claims a known bot, HTTP, or automation client",
      isBotUserAgent(context.userAgent),
      0.9,
      "high",
    ),
    createSignal(
      "missing-user-agent",
      "Request has no User-Agent header",
      isMissingUserAgent(context),
      0.6,
      "medium",
    ),
    createSignal(
      "crawler-identity-spoofed",
      "Trusted edge conclusively rejected the claimed crawler identity",
      context.crawlerVerificationStatus === "spoofed",
      0.95,
      "high",
    ),
    createSignal(
      "client-hints-mismatch",
      "User-Agent version conflicts with sec-ch-ua",
      isClientHintsMismatchForFamily(context.userAgent, context.secChUa, uaFamily),
      0.65,
      "high",
    ),
    createSignal(
      "missing-client-hints",
      "Chrome User-Agent without sec-ch-ua over HTTPS",
      isMissingClientHints(context),
      0.3,
      "medium",
    ),
    createSignal(
      "client-user-agent-mismatch",
      "HTTP User-Agent conflicts with the browser-reported User-Agent",
      isClientUserAgentMismatch(context.userAgent, context.clientUserAgent),
      0.8,
      "high",
    ),
    createSignal(
      "client-language-mismatch",
      "Accept-Language conflicts with browser-reported languages",
      isClientLanguageMismatch(
        context.acceptLanguage,
        context.clientLanguage,
        context.clientLanguages,
      ),
      0.45,
      "medium",
    ),
    createSignal(
      "client-platform-mismatch",
      "User-Agent OS conflicts with browser or Client Hints platform",
      isClientPlatformMismatch(
        context.userAgent,
        context.clientPlatform,
        context.secChUaPlatform,
      ),
      0.55,
      "high",
    ),
    createSignal(
      "client-hints-mobile-mismatch",
      "sec-ch-ua-mobile conflicts with the User-Agent",
      isClientHintsMobileMismatch(context.userAgent, context.secChUaMobile),
      0.55,
      "high",
    ),
    createSignal(
      "missing-browser-headers",
      "Browser-like User-Agent is missing Fetch Metadata headers",
      isMissingBrowserHeaders(context, requireBrowserHeaders),
      0.35,
      "medium",
    ),
    createSignal(
      "timezone-mismatch",
      "Client-reported timezone does not match GeoIP timezone",
      isTimezoneMismatch(
        context.ipTimezone,
        context.clientTimezone,
        timezoneToleranceMinutes,
      ),
      // Below the default 0.5 threshold on purpose: a lone timezone mismatch is
      // routine for VPN users and travelers, so it corroborates rather than
      // blocks on its own.
      0.45,
      "high",
    ),
    createSignal(
      "known-suspicious-tls",
      suspiciousTlsEntry
        ? `TLS fingerprint matches ${suspiciousTlsEntry.label}`
        : "TLS fingerprint matches a known automation/scripting client",
      suspiciousTlsEntry !== undefined,
      0.55,
      suspiciousTlsEntry?.confidence ?? "high",
    ),
    createSignal(
      "tls-user-agent-mismatch",
      "TLS fingerprint is inconsistent with the declared user agent",
      tlsUaMismatch,
      0.5,
      suspiciousTlsEntry?.confidence ?? "high",
    ),
    createSignal(
      "missing-tls-fingerprint",
      "Browser-like user agent without a TLS fingerprint",
      requireTlsFingerprint && isBrowserUa && !context.tlsFingerprint,
      0.25,
      "medium",
    ),
    createSignal(
      "accept-language-geo-mismatch",
      "Accept-Language does not include the GeoIP country",
      isAcceptLanguageGeoMismatch(context.acceptLanguage, context.ipCountry),
      0.2,
      "low",
    ),
    createSignal(
      "datacenter-browser-mismatch",
      "Datacenter/hosting IP with a residential browser user agent",
      isDatacenterBrowserMismatch(context.isDatacenterIp, context.userAgent),
      0.35,
      "medium",
    ),
    createSignal(
      "abuse-listed-ip",
      "IP appears on the AbuseIPDB 30-day blocklist",
      Boolean(context.isAbuseListedIp),
      0.6,
      "high",
    ),
    createSignal(
      "icloud-private-relay",
      "IP is an iCloud Private Relay egress address",
      Boolean(context.isIcloudPrivateRelay),
      0.15,
      "low",
    ),
  ];

  return { signals, uaFamily, suspiciousTlsEntry };
}

/**
 * Evaluates every server-side heuristic and returns the weighted signal list.
 * @internal
 */
export function buildServerSignals(
  context: ServerClientContext,
  options: ServerDetectorOptions = {},
): ServerSignal[] {
  return buildServerSignalsWithMeta(context, options).signals;
}
