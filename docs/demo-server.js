import { collectFrontendFingerprint } from "./browser.js";

/* ===================== device intelligence demo server ==================== */

// The site is static, so the identification "server" runs in this tab: the
// real bot-signal/edge engine (WebCrypto, no Node built-ins). Its database is
// kept under its own storage key, separate from the client-side identifiers
// that "Wipe" removes, exactly as your real database is separate from the
// visitor's browser.
const DEMO_DB_KEY = "bot-signal-demo:db";
const DEMO_SALT = "bot-signal-public-demo-salt-do-not-reuse-0001";
export const DEMO_ENDPOINT = "/demo/bot-signal";
let demoServer = null;

function readDemoDb() {
  try {
    const records = JSON.parse(localStorage.getItem(DEMO_DB_KEY) ?? "[]");
    return Array.isArray(records) ? records : [];
  } catch {
    return [];
  }
}

export function loadDemoServer() {
  demoServer ??= import("./edge.js").then(async (engine) => {
    const store = new engine.MemoryVisitorStore();
    for (const record of readDemoDb()) await store.saveVisitor(record);
    const intel = engine.createDeviceIntelligence({ salt: DEMO_SALT, store });
    async function persist(visitorId) {
      try {
        const record = await store.getVisitor(visitorId);
        const others = readDemoDb().filter((entry) => entry.visitorId !== visitorId);
        localStorage.setItem(DEMO_DB_KEY, JSON.stringify([...others, record].filter(Boolean).slice(-25)));
      } catch {
        /* storage full or blocked: the demo keeps working in memory */
      }
    }
    return { engine, intel, store, persist };
  });
  return demoServer;
}

export const SCENARIOS = {
  you: {
    desc: "Your real browser, exactly as it is. Most people sail through with no challenge at all.",
    request: () => ({ userAgent: navigator.userAgent, acceptLanguage: (navigator.languages ?? []).join(",") }),
    mutate: (payload) => payload,
  },
  clean: { desc: "Simulated visit with no risk signals. The server issues a single-use token." },
  grey: { desc: "Simulated private browser with canvas tampering. Try signup for a challenge, then content for a more lenient policy." },
  farm: { desc: "Simulated device with three prior accounts. Signup checks the number of accounts seen in 24 hours." },
  bot: { desc: "Simulated Python HTTP client. The server checks its User-Agent and refuses the request." },
};

export async function simulation(key) {
  const { engine } = await loadDemoServer();
  const intel = engine.createDeviceIntelligence({ salt: DEMO_SALT });
  const request = { userAgent: key === "bot" ? "python-requests/2.31.0" : "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 Version/18.0 Safari/605.1.15" };
  // Use one complete synthetic device for both prior visits and this submission.
  const components = Object.fromEntries(engine.DEVICE_COMPONENT_NAMES.map((name) => [name, "demo-" + name]));
  Object.assign(components, { platform: "MacIntel", timezone: "Europe/Stockholm", languages: "en-US,en" });
  const grey = key === "grey";
  return {
    intel,
    request: () => request,
    mutate: (payload) => ({
      ...payload,
      components,
      storageToken: null,
      detection: { suspicionScore: 0, signals: [], automationKind: "unknown" },
      smartSignals: {
        incognito: grey, privacyBrowser: grey ? "brave" : null,
        virtualMachine: false, virtualMachineEvidence: null,
        tampering: grey ? ["isCanvasNoiseInjected"] : [],
      },
    }),
  };
}

// Keep the comparison entirely separate from persisted visits and browser tokens.
export async function browserComparison() {
  const { engine } = await loadDemoServer();
  const intel = engine.createDeviceIntelligence({ salt: DEMO_SALT, crossBrowserDeviceId: true });
  const clean = await simulation("clean");
  const base = clean.mutate({ v: 1, durationMs: 0 });
  const request = { clientIp: "192.0.2.10" };
  function visit(engine, overrides, context = request) {
    const components = {
      ...base.components, screen: "900x1440x24@2", hardware: "8|8", touch: "0|0", ...overrides,
    };
    return engine.identify({ payload: { ...base, components }, request: context });
  }
  const { event: chrome } = await visit(intel, { browser: "chrome/macos", platform: "macOS" });
  const seed = await intel.getVisitor(chrome.visitorId);
  return async ({ fonts, screen, network }) => {
    const store = new engine.MemoryVisitorStore();
    await store.saveVisitor(seed);
    const trial = engine.createDeviceIntelligence({ salt: DEMO_SALT, store, crossBrowserDeviceId: true });
    const { event: safari } = await visit(trial, {
      browser: "safari/macos", hardware: "8|?", canvas: "safari", audio: "safari",
      webgl: "safari", math: "safari", vendor: "Apple",
      fonts: fonts ? base.components.fonts : "restricted",
      screen: screen ? "900x1440x24@2" : "1080x1920x24@1",
    }, network ? request : { clientIp: "192.0.2.11" });
    return { chrome, safari };
  };
}

function jsonResponse(status, body) {
  return new Response(JSON.stringify(body), { status, headers: { "content-type": "application/json" } });
}

/** A `fetch` that routes bot-signal requests to the in-tab engine and reports each step. */
export function demoFetch(scenarioKey, onStep, simulated) {
  const scenario = simulated ?? SCENARIOS.you;
  return async (_url, init) => {
    const { intel, persist } = simulated ?? await loadDemoServer();
    const body = JSON.parse(init.body);
    if (body.solution) {
      const verified = await intel.verifyChallenge(body.solution);
      onStep({ type: "verify", verified });
      return verified.valid
        ? jsonResponse(200, { decision: "allow", token: verified.token })
        : jsonResponse(403, { decision: "block", error: "challenge_failed" });
    }
    const result = await intel.identify({
      payload: scenario.mutate(body.payload),
      request: scenario.request(),
      action: body.action,
      linkedId: body.linkedId,
      url: body.url,
    });
    await persist?.(result.event.visitorId);
    // Keep the frontend profile separate from server matching and decisions.
    const fingerprint = scenarioKey === "you"
      ? await collectFrontendFingerprint(window, body.payload.components)
      : null;
    const event = scenarioKey === "you"
      ? { ...result.event, deviceId: fingerprint?.deviceId ?? null }
      : result.event;
    onStep({ type: "identify", result: { ...result, event }, fingerprint, durationMs: body.payload.durationMs });
    return jsonResponse(200, {
      eventId: result.event.eventId,
      visitorId: result.event.visitorId,
      deviceId: event.deviceId ?? undefined,
      deviceConfidence: result.event.deviceConfidence,
      confidence: result.event.confidence,
      sealedResult: result.sealedResult,
      // Simulated attackers don't get to plant identifiers in your real browser.
      storageToken: scenarioKey === "you" ? result.storageToken : undefined,
      decision: result.decision,
      token: result.token,
      challenge: result.challenge,
    });
  };
}
