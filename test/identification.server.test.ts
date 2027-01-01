import { describe, expect, it, vi } from "vitest";
import {
  buildIndexKeys,
  buildRequestContext,
  compareDigests,
  computeSuspectScore,
  createDeviceIntelligence,
  createIdentifyHandler,
  digestComponents,
  InvalidPayloadError,
  MemoryVisitorStore,
  parseDevicePayload,
  sealResult,
  unsealResult,
  type IdentificationEvent,
  type SmartSignals,
} from "../src/server.js";
import { DEVICE_COMPONENT_NAMES, type DeviceComponents, type DeviceSignalsPayload } from "../src/identification/types.js";

const SALT = "test-salt-test-salt-test-salt-test-salt";
const CHROME_UA =
  "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/121.0.0.0 Safari/537.36";
const serverDetection = { lookupGeo: false, checkIpLists: false };

function components(overrides: Partial<DeviceComponents> = {}): DeviceComponents {
  const base = Object.fromEntries(DEVICE_COMPONENT_NAMES.map((name) => [name, `${name}-A`])) as DeviceComponents;
  return { ...base, ...overrides };
}

function payload(overrides: Partial<DeviceSignalsPayload> = {}): DeviceSignalsPayload {
  return {
    v: 1,
    components: components(),
    smartSignals: { incognito: false, privacyBrowser: null, virtualMachine: false, virtualMachineEvidence: null, tampering: [] },
    detection: { suspicionScore: 0, signals: [], automationKind: "unknown" },
    storageToken: null,
    durationMs: 10,
    ...overrides,
  };
}

const browserRequest = { userAgent: CHROME_UA, acceptLanguage: "en-US", clientIp: "84.212.7.19" };

function clock(start = 1_000_000_000_000) {
  let current = start;
  return { now: () => current, advance: (ms: number) => (current += ms) };
}

describe("parseDevicePayload", () => {
  it("accepts a valid payload and normalises missing components to null", () => {
    const input = payload();
    delete (input.components as Partial<DeviceComponents>).audio;
    const parsed = parseDevicePayload({ ...input, storageToken: "a".repeat(32) });
    expect(parsed.components.audio).toBeNull();
    expect(parsed.storageToken).toBe("a".repeat(32));
  });

  it.each([
    ["non-object", null],
    ["version", { ...payload(), v: 2 }],
    ["detection", { ...payload(), detection: [] }],
    ["score range", { ...payload(), detection: { suspicionScore: 2, signals: [], automationKind: "x" } }],
    ["score type", { ...payload(), detection: { suspicionScore: "0", signals: [], automationKind: "x" } }],
    ["NaN score", { ...payload(), detection: { suspicionScore: Number.NaN, signals: [], automationKind: "x" } }],
    ["negative score", { ...payload(), detection: { suspicionScore: -1, signals: [], automationKind: "x" } }],
    ["kind", { ...payload(), detection: { suspicionScore: 0, signals: [], automationKind: "bad kind!" } }],
    ["kind type", { ...payload(), detection: { suspicionScore: 0, signals: [], automationKind: 1 } }],
    ["signals list", { ...payload(), detection: { suspicionScore: 0, signals: "x", automationKind: "x" } }],
    ["too many signals", { ...payload(), detection: { suspicionScore: 0, signals: Array(101).fill("a"), automationKind: "x" } }],
    ["signal id", { ...payload(), detection: { suspicionScore: 0, signals: ["<script>"], automationKind: "x" } }],
    ["signal type", { ...payload(), detection: { suspicionScore: 0, signals: [1], automationKind: "x" } }],
    ["token", { ...payload(), storageToken: "short" }],
    ["token type", { ...payload(), storageToken: 5 }],
    ["duration", { ...payload(), durationMs: -1 }],
    ["duration type", { ...payload(), durationMs: "1" }],
    ["duration infinite", { ...payload(), durationMs: Infinity }],
    ["components", { ...payload(), components: "x" }],
    ["component length", { ...payload(), components: components({ canvas: "x".repeat(257) }) }],
    ["component type", { ...payload(), components: { ...components(), canvas: 1 } }],
    ["smart signals", { ...payload(), smartSignals: null }],
    ["incognito", { ...payload(), smartSignals: { ...payload().smartSignals, incognito: "yes" } }],
    ["privacy browser", { ...payload(), smartSignals: { ...payload().smartSignals, privacyBrowser: "evil" } }],
    ["vm", { ...payload(), smartSignals: { ...payload().smartSignals, virtualMachine: 1 } }],
    ["vm evidence", { ...payload(), smartSignals: { ...payload().smartSignals, virtualMachineEvidence: 5 } }],
    ["vm evidence length", { ...payload(), smartSignals: { ...payload().smartSignals, virtualMachineEvidence: "x".repeat(65) } }],
  ])("rejects invalid %s", (_label, input) => {
    expect(() => parseDevicePayload(input)).toThrow(InvalidPayloadError);
  });

  it("accepts privacy browser and vm evidence values", () => {
    const parsed = parseDevicePayload(
      payload({ smartSignals: { incognito: null, privacyBrowser: "brave", virtualMachine: true, virtualMachineEvidence: "VMware", tampering: ["isCanvasTampered"] } }),
    );
    expect(parsed.smartSignals.privacyBrowser).toBe("brave");
  });
});

describe("matching", () => {
  it("salts digests so deployments cannot correlate visitors", async () => {
    const a = await digestComponents(components(), SALT);
    const b = await digestComponents(components(), `${SALT}-other`);
    expect(a.canvas).not.toBe(b.canvas);
    expect(compareDigests(a, b).score).toBe(0);
  });

  it("skips null components in digests and index groups", async () => {
    const digests = await digestComponents(components({ canvas: null }), SALT);
    expect(digests.canvas).toBeUndefined();
    expect(buildIndexKeys(digests)).toHaveLength(2);
  });

  it("weights matched and changed components", async () => {
    const a = await digestComponents(components(), SALT);
    const b = await digestComponents(components({ screen: "other" }), SALT);
    const similarity = compareDigests(a, b);
    expect(similarity.changed).toEqual(["screen"]);
    expect(similarity.score).toBeGreaterThan(0.95);
    expect(compareDigests({}, {}).score).toBe(0);
  });
});

describe("sealResult", () => {
  const key = Buffer.alloc(32, 1);

  it("round-trips and rejects tampering", async () => {
    const sealed = await sealResult({ visitorId: "v" }, key);
    expect(await unsealResult(sealed, key.toString("base64"))).toEqual({ visitorId: "v" });
    const bytes = Buffer.from(sealed, "base64url");
    bytes[bytes.length - 1] ^= 1;
    await expect(unsealResult(bytes.toString("base64url"), key)).rejects.toThrow();
    await expect(unsealResult("AAAA", key)).rejects.toThrow(/malformed/);
    const wrongVersion = Buffer.from(sealed, "base64url");
    wrongVersion[0] = 9;
    await expect(unsealResult(wrongVersion.toString("base64url"), key)).rejects.toThrow(/malformed/);
  });

  it("requires a 32-byte key", async () => {
    await expect(sealResult({}, "c2hvcnQ=")).rejects.toThrow(/32 bytes/);
  });
});

describe("createDeviceIntelligence", () => {
  it("requires a long salt", () => {
    expect(() => createDeviceIntelligence({ salt: "short" })).toThrow(/salt/);
    expect(() => createDeviceIntelligence({} as never)).toThrow(/salt/);
  });

  it("returns the same visitor after storage is cleared and survives small drift", async () => {
    const intel = createDeviceIntelligence({ salt: SALT, serverDetection });
    const first = await intel.identify({ payload: payload(), request: browserRequest });
    expect(first.event.isNewVisitor).toBe(true);
    expect(first.event.matchedBy).toBe("new");

    const withToken = await intel.identify({ payload: payload({ storageToken: first.storageToken }), request: browserRequest });
    expect(withToken.event.visitorId).toBe(first.event.visitorId);
    expect(withToken.event.matchedBy).toBe("storage");
    expect(withToken.event.confidence).toBe(0.99);
    expect(withToken.storageToken).toBe(first.storageToken);

    const cleared = await intel.identify({ payload: payload({ components: components({ screen: "2560x1440x24@1" }) }), request: browserRequest });
    expect(cleared.event.visitorId).toBe(first.event.visitorId);
    expect(cleared.event.matchedBy).toBe("fingerprint");
    expect(cleared.event.visitCount).toBe(3);
  });

  it("assigns a different visitor to a different device", async () => {
    const intel = createDeviceIntelligence({ salt: SALT, serverDetection });
    const a = await intel.identify({ payload: payload(), request: browserRequest });
    const other = Object.fromEntries(DEVICE_COMPONENT_NAMES.map((n) => [n, `${n}-B`])) as DeviceComponents;
    const b = await intel.identify({ payload: payload({ components: other }), request: browserRequest });
    expect(b.event.visitorId).not.toBe(a.event.visitorId);
  });

  it("does not let a copied token hijack another device's identity", async () => {
    const intel = createDeviceIntelligence({ salt: SALT, serverDetection });
    const victim = await intel.identify({ payload: payload(), request: browserRequest });
    const other = Object.fromEntries(DEVICE_COMPONENT_NAMES.map((n) => [n, `${n}-B`])) as DeviceComponents;
    const attacker = await intel.identify({ payload: payload({ components: other, storageToken: victim.storageToken }), request: browserRequest });
    expect(attacker.event.visitorId).not.toBe(victim.event.visitorId);
    expect(attacker.storageToken).not.toBe(victim.storageToken);
  });

  it("uses lower token confidence on moderate drift and ignores unknown tokens", async () => {
    const intel = createDeviceIntelligence({ salt: SALT, serverDetection });
    const first = await intel.identify({ payload: payload(), request: browserRequest });
    const drifted = components({ canvas: "x", fonts: "x", webgl: "x" });
    const result = await intel.identify({ payload: payload({ components: drifted, storageToken: first.storageToken }), request: browserRequest });
    expect(result.event.confidence).toBe(0.95);
    const unknown = await intel.identify({ payload: payload({ components: drifted, storageToken: "z".repeat(32) }), request: browserRequest });
    expect(unknown.event.matchedBy).toBe("fingerprint");
  });

  it("lowers confidence when identical devices are indistinguishable", async () => {
    const store = new MemoryVisitorStore();
    const intel = createDeviceIntelligence({ salt: SALT, store, serverDetection });
    const first = await intel.identify({ payload: payload(), request: browserRequest });
    const twin = await store.getVisitor(first.event.visitorId);
    await store.saveVisitor({ ...twin!, visitorId: "twin", storageTokens: [] });
    const result = await intel.identify({ payload: payload(), request: browserRequest });
    expect(result.event.confidence).toBe(0.78);
  });

  it("ignores candidates with too little comparable data", async () => {
    const intel = createDeviceIntelligence({ salt: SALT, serverDetection });
    const sparse = Object.fromEntries(DEVICE_COMPONENT_NAMES.map((n) => [n, null])) as DeviceComponents;
    Object.assign(sparse, { webgl: "w", platform: "p", architecture: "a", math: "m" });
    const a = await intel.identify({ payload: payload({ components: sparse }), request: browserRequest });
    const b = await intel.identify({ payload: payload({ components: sparse }), request: browserRequest });
    expect(b.event.visitorId).not.toBe(a.event.visitorId);
  });

  it("produces bot, vpn, tampering, velocity and suspect score signals", async () => {
    const time = clock();
    const onEvent = vi.fn();
    const intel = createDeviceIntelligence({
      salt: SALT,
      now: time.now,
      highActivityThreshold: 2,
      sealKey: Buffer.alloc(32, 2),
      onEvent,
      serverDetection,
    });
    const risky = payload({
      smartSignals: { incognito: true, privacyBrowser: "brave", virtualMachine: true, virtualMachineEvidence: "VMware", tampering: ["isNativeFunctionTampered"] },
      detection: { suspicionScore: 1, signals: ["isWebDriver"], automationKind: "selenium" },
    });
    const accounts = ["a", "b", "c"];
    const countries: Array<[string, string]> = [["1.1.1.1", "SE"], ["2.2.2.2", "US"], ["3.3.3.3", "DE"]];
    let last: IdentificationEvent | undefined;
    for (const [index, linkedId] of accounts.entries()) {
      time.advance(1000);
      const [ip] = countries[index]!;
      const result = await intel.identify({
        payload: risky,
        request: { ...browserRequest, clientIp: ip, ipCountry: countries[index]![1], isDatacenterIp: true, isAbuseListedIp: true, isIcloudPrivateRelay: true, ipTimezone: "Asia/Tokyo", clientTimezone: "Europe/Stockholm" },
        linkedId,
        tag: { flow: "signup" },
        url: "https://example.com/signup",
      });
      last = result.event;
      expect(result.sealedResult).not.toBeNull();
    }
    const signals = last!.smartSignals;
    expect(signals.bot.result).toBe("bad");
    expect(signals.bot.automationKind).toBe("selenium");
    expect(signals.bot.signals).toContain("client:isWebDriver");
    expect(signals.vpn.detected).toBe(true);
    expect(signals.proxy).toBe(true);
    expect(signals.highActivity).toBe(true);
    expect(signals.velocity.distinctLinkedId["24h"]).toBe(3);
    expect(signals.velocity.distinctCountry["1h"]).toBe(3);
    expect(signals.suspectScore).toBe(100);
    expect(onEvent).toHaveBeenCalledTimes(3);
    expect(last!.tag).toEqual({ flow: "signup" });
  });

  it("marks verified crawlers good and keeps unknown client kinds unknown", async () => {
    const intel = createDeviceIntelligence({ salt: SALT, serverDetection });
    const result = await intel.identify({
      payload: payload({ detection: { suspicionScore: 0, signals: [], automationKind: "madeup" } }),
      request: { ...browserRequest, crawlerVerificationStatus: "verified", clientIp: undefined },
    });
    expect(result.event.smartSignals.bot.result).toBe("good");
    expect(result.event.smartSignals.bot.automationKind).toBe("unknown");
    expect(result.event.smartSignals.velocity.ipDistinctVisitors["24h"]).toBe(0);
    expect(result.event.ip).toBeNull();
  });

  it("keeps a recognised client automation kind when the server sees none", async () => {
    const intel = createDeviceIntelligence({ salt: SALT, serverDetection });
    const result = await intel.identify({
      payload: payload({ detection: { suspicionScore: 1, signals: ["isPlaywright"], automationKind: "playwright" } }),
      request: { userAgent: CHROME_UA },
    });
    expect(result.event.smartSignals.bot.automationKind).toBe("playwright");
    const unknown = await intel.identify({
      payload: payload({ detection: { suspicionScore: 0, signals: [], automationKind: "madeup" } }),
      request: { userAgent: CHROME_UA },
    });
    expect(unknown.event.smartSignals.bot.automationKind).toBe("unknown");
  });

  it("uses server automation attribution for scripted clients", async () => {
    const intel = createDeviceIntelligence({ salt: SALT, serverDetection });
    const result = await intel.identify({
      payload: payload({ components: components({ timezone: null, languages: null, platform: null }) }),
      request: { userAgent: "curl/8.4.0", clientIp: "5.5.5.5" },
    });
    expect(result.event.smartSignals.bot.result).toBe("bad");
    expect(result.event.smartSignals.bot.automationKind).toBe("curl");
  });

  it("supports event lookup, search and GDPR deletion", async () => {
    const intel = createDeviceIntelligence({ salt: SALT, serverDetection });
    const { event } = await intel.identify({ payload: payload(), request: browserRequest, linkedId: "user-1" });
    expect(await intel.getEvent(event.eventId)).toEqual(event);
    expect(await intel.searchEvents({ linkedId: "user-1" })).toHaveLength(1);
    expect((await intel.getVisitor(event.visitorId))?.visitCount).toBe(1);
    expect(await intel.deleteVisitor(event.visitorId)).toBe(true);
    expect(await intel.deleteVisitor(event.visitorId)).toBe(false);
    expect(await intel.getEvent(event.eventId)).toBeUndefined();
  });
});

describe("computeSuspectScore", () => {
  it("is zero for a clean visitor", () => {
    const zero = { "5m": 0, "1h": 0, "24h": 0 };
    const clean: Omit<SmartSignals, "suspectScore"> = {
      bot: { result: "notDetected", automationKind: "unknown", serverScore: 0, clientScore: 0, signals: [] },
      vpn: { detected: false, methods: { timezoneMismatch: false, privateRelay: false, datacenter: false } },
      proxy: false,
      ipBlocklist: false,
      incognito: null,
      privacyBrowser: null,
      virtualMachine: false,
      tampering: { detected: false, signals: [] },
      highActivity: false,
      velocity: { events: zero, distinctIp: zero, distinctCountry: zero, distinctLinkedId: zero, ipDistinctVisitors: zero },
      ipInfo: { ip: null, country: null, timezone: null, datacenterProvider: null },
    };
    expect(computeSuspectScore(clean)).toBe(0);
    const busy = { "5m": 20, "1h": 20, "24h": 20 };
    expect(computeSuspectScore({ ...clean, velocity: { ...clean.velocity, distinctIp: busy, ipDistinctVisitors: busy } })).toBe(16);
  });
});

describe("MemoryVisitorStore", () => {
  it("prunes by retention and max events, and honours query limits", async () => {
    const time = clock();
    const store = new MemoryVisitorStore({ now: time.now, retentionMs: 1000, maxEvents: 2 });
    const event = (id: string, timestamp: number) => ({ eventId: id, visitorId: "v", timestamp, ip: "1.1.1.1", linkedId: null }) as IdentificationEvent;
    await store.addEvent(event("old", time.now() - 5000));
    await store.addEvent(event("a", time.now()));
    await store.addEvent(event("b", time.now()));
    await store.addEvent(event("c", time.now()));
    expect((await store.queryEvents({})).map((e) => e.eventId)).toEqual(["c", "b"]);
    expect(await store.queryEvents({ limit: 1 })).toHaveLength(1);
    expect(await store.queryEvents({ ip: "9.9.9.9" })).toHaveLength(0);
    expect(await store.queryEvents({ since: time.now() + 1 })).toHaveLength(0);
    expect(await store.findVisitorByStorageToken("nope")).toBeUndefined();
  });

  it("re-indexes visitors on save", async () => {
    const store = new MemoryVisitorStore({ now: () => 0 });
    const record = { visitorId: "v", digests: {}, indexKeys: ["k1"], storageTokens: ["t1"], firstSeenAt: 0, lastSeenAt: 0, visitCount: 1 };
    await store.saveVisitor(record);
    await store.saveVisitor({ ...record, indexKeys: ["k2"], storageTokens: ["t2"] });
    expect(await store.findCandidates(["k1"])).toHaveLength(0);
    expect(await store.findCandidates(["k2", "missing"])).toHaveLength(1);
    expect(await store.findVisitorByStorageToken("t1")).toBeUndefined();
    expect((await store.findVisitorByStorageToken("t2"))?.visitorId).toBe("v");
  });

  it("handles late arrivals, replacements, direct expiry and combined filters", async () => {
    const time = clock(100);
    const store = new MemoryVisitorStore({ now: time.now, retentionMs: 100, maxEvents: 3 });
    const add = (timestamp: number, ip: string | null = "a") =>
      store.addEvent({ eventId: String(timestamp), visitorId: "v", timestamp, ip, linkedId: "account" } as IdentificationEvent);
    await add(90);
    await add(50);
    expect(await store.queryEvents({ since: 80 })).toMatchObject([{ timestamp: 90 }]);
    expect(await store.queryEvents({ visitorId: "v", linkedId: "absent" })).toEqual([]);
    expect(await store.queryEvents({ linkedId: "account" })).toHaveLength(2);
    expect(await store.queryEvents({ linkedId: "absent" })).toEqual([]);
    expect(await store.queryEvents({ limit: 0 })).toEqual([]);
    await add(70);
    await add(60);
    await add(60, null);
    expect(await store.getEvent("50")).toBeUndefined();
    expect(await store.queryEvents({ visitorId: "v", ip: "a" })).toMatchObject([{ timestamp: 90 }, { timestamp: 70 }]);
    expect(await store.queryEvents({ ip: "a" })).toHaveLength(2);
    time.advance(91);
    expect(await store.getEvent("90")).toBeUndefined();
    expect(await store.queryEvents({ visitorId: "v" })).toEqual([]);
  });

  it("expires inactive visitors and evicts the least recently seen across every index", async () => {
    const time = clock(100);
    const store = new MemoryVisitorStore({ now: time.now, visitorRetentionMs: 10, maxVisitors: 2 });
    const save = (id: string, lastSeenAt: number) => store.saveVisitor({
      visitorId: id, indexKeys: ["shared"], storageTokens: [id], digests: {},
      visitCount: 1, firstSeenAt: 90, lastSeenAt,
    });
    await save("a", 91);
    await save("b", 92);
    await save("a", 100);
    await save("c", 98);
    expect(await store.findVisitorByStorageToken("b")).toBeUndefined();
    time.advance(10);
    expect(await store.findCandidates(["shared"])).toMatchObject([{ visitorId: "a" }]);
    time.advance(1);
    expect(await store.getVisitor("a")).toBeUndefined();
    expect(await store.findVisitorByStorageToken("a")).toBeUndefined();
    expect(await store.findCandidates(["shared"])).toEqual([]);
  });

  it("tracks overlapping visits across two engines without losing updates", async () => {
    const store = new MemoryVisitorStore();
    const engines = [1, 2].map(() => createDeviceIntelligence({ salt: SALT, store, serverDetection }));
    const visits = await Promise.all(Array.from({ length: 10 }, (_, i) =>
      engines[i % 2].identify({ request: browserRequest, payload: payload(), linkedId: String(i) })));
    expect(new Set(visits.map(v => v.event.visitorId)).size).toBe(1);
    const newest = visits.find(v => v.event.visitCount === 10);
    expect(newest?.event.smartSignals.velocity.distinctLinkedId["24h"]).toBe(10);
  });

  it("releases the write queue on failure and runs onEvent outside it", async () => {
    const store = new MemoryVisitorStore();
    const input = { payload: payload(), request: browserRequest };
    const nested = createDeviceIntelligence({ salt: SALT, store, serverDetection });
    const onEvent = vi.fn(async () => { await nested.identify(input); });
    const intel = createDeviceIntelligence({ salt: SALT, store, serverDetection, onEvent });
    vi.spyOn(store, "findCandidates").mockRejectedValueOnce(new Error("unavailable"));
    await expect(intel.identify(input)).rejects.toThrow("unavailable");
    const { event } = await intel.identify(input);
    expect((await store.getVisitor(event.visitorId))?.visitCount).toBe(2);
  });

  it("keeps database adapters independent of the memory queue", async () => {
    const store = new MemoryVisitorStore();
    const adapter = {
      getVisitor: store.getVisitor.bind(store),
      findVisitorByStorageToken: store.findVisitorByStorageToken.bind(store),
      findCandidates: store.findCandidates.bind(store),
      saveVisitor: store.saveVisitor.bind(store),
      addEvent: store.addEvent.bind(store),
      getEvent: store.getEvent.bind(store),
      queryEvents: store.queryEvents.bind(store),
      deleteVisitor: store.deleteVisitor.bind(store),
      consumeOnce: store.consumeOnce.bind(store),
    };
    const intel = createDeviceIntelligence({ salt: SALT, serverDetection, store: adapter });
    expect((await intel.identify({ payload: payload(), request: browserRequest })).event.visitCount).toBe(1);
  });

  it("orders mixed expiries and keeps replay protection through the exact deadline", async () => {
    const time = clock(0);
    const store = new MemoryVisitorStore({ now: time.now });
    const deadlines = [9, 3, 5, 6, 8, 2, 1, 7, 4, 12, 11, 10];
    for (const n of deadlines) expect(await store.consumeOnce(String(n), n)).toBe(true);
    for (let i = 1; i <= 12; i++) {
      time.advance(1);
      expect(await store.consumeOnce(String(i), i)).toBe(false);
      expect(await store.consumeOnce(String(i - 1), 100)).toBe(true);
    }
  });

  it("uses defaults", async () => {
    const store = new MemoryVisitorStore();
    expect(await store.queryEvents({})).toEqual([]);
  });
});

describe("createIdentifyHandler", () => {
  const intel = () => createDeviceIntelligence({ salt: SALT, serverDetection });
  const post = (body: string, headers: Record<string, string> = {}) =>
    new Request("http://localhost/api/identify", { method: "POST", body, headers: { "user-agent": CHROME_UA, ...headers } });

  it("returns optional device fields through the handler", async () => {
    const engine = createDeviceIntelligence({ salt: SALT, serverDetection, crossBrowserDeviceId: true });
    const handler = createIdentifyHandler(engine, { getClientIp: () => undefined });
    const response = await handler(post(JSON.stringify({ payload: payload() })));
    expect(await response.json()).toMatchObject({ deviceId: expect.any(String), deviceConfidence: 0 });
  });

  it("requires an IP source", () => {
    expect(() => createIdentifyHandler(intel())).toThrow(/getClientIp/);
  });

  it("identifies, exposes only ids by default, and sanitises inputs", async () => {
    const handler = createIdentifyHandler(intel(), { trustProxyHeader: "x-forwarded-for" });
    const response = await handler(
      post(JSON.stringify({ payload: payload(), linkedId: "u".repeat(300), tag: { a: 1, b: { nested: true }, c: "x".repeat(300) }, url: "https://x" }), { "x-forwarded-for": "84.212.7.19, 10.0.0.1" }),
    );
    expect(response.status).toBe(200);
    const body = (await response.json()) as Record<string, unknown>;
    expect(Object.keys(body).sort()).toEqual(["challenge", "confidence", "decision", "eventId", "sealedResult", "storageToken", "token", "visitorId"]);
    expect(body).not.toHaveProperty("reasons");
    expect(body).not.toHaveProperty("smartSignals");
  });

  it("supports exposing extra fields and ignores non-object tags", async () => {
    const handler = createIdentifyHandler(intel(), { getClientIp: () => "84.212.7.19", exposeToClient: (event) => ({ suspectScore: event.smartSignals.suspectScore }) });
    const response = await handler(post(JSON.stringify({ payload: payload(), tag: ["x"] })));
    expect(((await response.json()) as { suspectScore: number }).suspectScore).toBe(0);
  });

  it("accepts exactly 64 KiB and cancels an oversized stream before EOF", async () => {
    const handler = createIdentifyHandler(intel(), { getClientIp: () => undefined });
    const data = JSON.stringify({ payload: payload() });
    expect((await handler(post(data.padEnd(65536)))).status).toBe(200);
    const cancel = vi.fn();
    const body = new ReadableStream({
      start(controller) {
        controller.enqueue(new TextEncoder().encode("é".repeat(32768)));
        controller.enqueue(new Uint8Array(1));
      },
      cancel,
    });
    const request = new Request("http://localhost", {
      method: "POST", body, duplex: "half",
    } as RequestInit);
    expect((await handler(request)).status).toBe(413);
    expect(cancel).toHaveBeenCalledOnce();
    expect(body.locked).toBe(false);
  });

  it("rejects bad requests", async () => {
    const handler = createIdentifyHandler(intel(), { getClientIp: () => undefined });
    expect((await handler(new Request("http://localhost", { method: "GET" }))).status).toBe(405);
    expect((await handler(new Request("http://localhost", { method: "POST" }))).status).toBe(400);
    expect((await handler(post("x".repeat(70_000)))).status).toBe(413);
    expect((await handler(post("{"))).status).toBe(400);
    expect((await handler(post("null"))).status).toBe(400);
    expect((await handler(post(JSON.stringify({ payload: { v: 9 } })))).status).toBe(400);
  });

  it("rethrows unexpected errors", async () => {
    const broken = { ...intel(), identify: () => Promise.reject(new Error("db down")) };
    const handler = createIdentifyHandler(broken, { getClientIp: () => "1.1.1.1" });
    await expect(handler(post(JSON.stringify({ payload: payload() })))).rejects.toThrow("db down");
  });

  it("builds request context only from configured trusted headers", () => {
    const request = new Request("http://localhost", {
      headers: { "x-ja3": "abc", "x-crawler": "verified", "x-forwarded-for": "" },
    });
    const context = buildRequestContext(request, { trustProxyHeader: "x-forwarded-for", tlsFingerprintHeader: "x-ja3", crawlerVerificationHeader: "x-crawler" });
    expect(context).toMatchObject({ tlsFingerprint: "abc", crawlerVerificationStatus: "verified", clientIp: undefined });
    const bogus = buildRequestContext(new Request("http://localhost", { headers: { "x-crawler": "trust-me" } }), { crawlerVerificationHeader: "x-crawler" });
    expect(bogus.crawlerVerificationStatus).toBeUndefined();
    expect(buildRequestContext(request, {}).tlsFingerprint).toBeUndefined();
  });
});

describe("cross-browser device grouping", () => {
  const engine = (crossBrowserDeviceId = true) =>
    createDeviceIntelligence({ salt: SALT, serverDetection, crossBrowserDeviceId });
  const visit = (intel: ReturnType<typeof engine>, overrides: Partial<DeviceComponents>) =>
    intel.identify({ payload: payload({ components: components(overrides) }), request: browserRequest });
  const chrome = { platform: "macOS", hardware: "8|8", screen: "900x1440x24@2", languages: "en-US,en" };
  const safari = {
    platform: "MacIntel", hardware: "8|?", screen: "900x1440x30@2", languages: "en-US",
    browser: "Safari", canvas: "b", audio: "b", webgl: "b", math: "b",
  };

  it("groups browsers without changing visitor matching or velocity", async () => {
    const intel = engine();
    const baseline = engine(false);
    const first = await visit(intel, chrome);
    const control = await visit(baseline, chrome);
    expect(control.event).not.toHaveProperty("deviceId");
    expect(first.event.deviceConfidence).toBe(0);
    const second = await visit(intel, safari);
    const other = await visit(baseline, safari);
    expect(second.event.visitorId).not.toBe(first.event.visitorId);
    expect(second.event).toMatchObject({
      deviceId: first.event.deviceId, deviceConfidence: 0.4, matchedBy: other.event.matchedBy,
      confidence: other.event.confidence, smartSignals: other.event.smartSignals,
    });
    expect((await visit(intel, safari)).event).toMatchObject({
      visitorId: second.event.visitorId, deviceId: first.event.deviceId, deviceConfidence: 0.4,
    });
    const third = await visit(intel, { ...safari, browser: "third", canvas: "c", audio: "c", webgl: "c", math: "c" });
    expect(third.event.deviceId).toBe(first.event.deviceId);
    expect((await visit(intel, { ...chrome, screen: null })).event.deviceConfidence).toBe(0);
  });

  it("does not group incomplete or contradictory profiles", async () => {
    const intel = engine();
    const first = await visit(intel, chrome);
    for (const hardware of ["?|?", null, "16|?"]) {
      const result = await visit(intel, { ...safari, hardware });
      expect(result.event.deviceId).not.toBe(first.event.deviceId);
      expect(result.event.deviceConfidence).toBe(0);
    }
  });

  it("handles stores missing the optional link confidence", async () => {
    const store = new MemoryVisitorStore();
    const intel = createDeviceIntelligence({ salt: SALT, serverDetection, crossBrowserDeviceId: true, store });
    const first = await visit(intel, chrome);
    const record = (await intel.getVisitor(first.event.visitorId))!;
    delete record.deviceLinkConfidence;
    await store.saveVisitor(record);
    expect((await visit(intel, safari)).event.deviceConfidence).toBe(0.4);
    expect((await visit(intel, chrome)).event.deviceConfidence).toBe(1);
  });

  it("limits weaker matches to recent different browsers on the same network", async () => {
    const time = clock();
    const intel = createDeviceIntelligence({ salt: SALT, serverDetection, crossBrowserDeviceId: true, now: time.now });
    const first = await visit(intel, { ...chrome, browser: "chrome/mac" });
    const other = { ...safari, screen: chrome.screen, browser: "safari/mac", fonts: "different", hardware: "6|?" };
    const away = await intel.identify({
      payload: payload({ components: components({ ...other, fonts: "away", canvas: "away", audio: "away", webgl: "away" }) }),
      request: { ...browserRequest, clientIp: "192.0.2.1" },
    });
    expect(away.event.deviceId).not.toBe(first.event.deviceId);
    expect((await visit(intel, other)).event).toMatchObject({
      deviceId: first.event.deviceId, deviceConfidence: 0.2, matchedBy: "new",
    });
    expect((await visit(intel, other)).event.deviceConfidence).toBe(0.2);
    time.advance(16 * 60_000);
    const late = await visit(intel, { ...other, browser: "firefox/mac", canvas: "late", audio: "late", webgl: "late", fonts: "late" });
    expect(late.event.deviceId).not.toBe(first.event.deviceId);
  });

  it("declines ambiguous groups even when each has enough supporting evidence", async () => {
    const intel = engine();
    const a = await visit(intel, chrome);
    const b = await visit(intel, { ...safari, intl: null, mediaQueries: "b" });
    expect(b.event.deviceId).not.toBe(a.event.deviceId);
    const c = await visit(intel, { ...chrome, browser: "c", canvas: "c", audio: "c", webgl: "b", mediaQueries: "b" });
    expect(c.event.deviceConfidence).toBe(0);
    expect([a.event.deviceId, b.event.deviceId]).not.toContain(c.event.deviceId);
  });

  it("ranks a higher-scoring candidate found after a weaker one and ignores events older than 24h", async () => {
    const now = 2_000_000_000;
    const baseStore = new MemoryVisitorStore({ now: () => now });
    const intel = createDeviceIntelligence({ salt: SALT, serverDetection, store: baseStore, now: () => now });
    const first = await visit(intel, { ...chrome, screen: "1x1", intl: "a", touch: "0|0" });
    const second = await visit(intel, { ...chrome, screen: "2x2", intl: "b", touch: "1|1", browser: "firefox/mac" });
    const baseRec = (await baseStore.getVisitor(first.event.visitorId))!;
    const betterRec = (await baseStore.getVisitor(second.event.visitorId))!;
    const customStore: typeof baseStore = Object.assign(Object.create(baseStore), {
      findCandidates: async () => [baseRec, betterRec],
      queryEvents: async (q: { visitorId?: string; ip?: string }) => {
        if (q.visitorId) {
          return [{ ...first.event, timestamp: now - 25 * 60 * 60_000 }];
        }
        return [{ ...first.event, timestamp: now - 25 * 60 * 60_000 }];
      },
    });
    const rankedIntel = createDeviceIntelligence({ salt: SALT, serverDetection, store: customStore, now: () => now });
    const matched = await visit(rankedIntel, { ...chrome, screen: "2x2", intl: "b", touch: "1|1", browser: "firefox/mac" });
    expect(matched.event.visitorId).toBe(second.event.visitorId);
    expect(matched.event.smartSignals.velocity.events["24h"]).toBe(1);
    expect(matched.event.smartSignals.velocity.ipDistinctVisitors["24h"]).toBe(1);
  });
});
