import { detectInstantClient, detectInstantClientAsync, VERSION } from "./browser.js";
import { $, copyText, setBanner } from "./ui.js";

const CHECKS = [
  ["isWebDriver", "navigator.webdriver is set — the standard automation beacon", "bad"],
  ["isAutomationArtifacts", "Soft umbrella for framework, legacy, or embedded-runtime leftovers", "bad"],
  ["isPlaywright", "Playwright binding, init-script, or exposed-function artifact", "bad"],
  ["isPuppeteer", "Puppeteer binding, evaluation, or exposed-function artifact", "bad"],
  ["isChromeDriver", "Distinctive ChromeDriver artifact", "bad"],
  ["isSuspiciousWebDriverDescriptor", "webdriver property was patched or deleted by a stealth layer", "bad"],
  ["isHeadless", "HeadlessChrome user agent or webdriver flag", "bad"],
  ["isSelenium", "Selenium markers on document", "bad"],
  ["isPhantomJS", "PhantomJS-specific callPhantom or _phantom global", "bad"],
  ["isNightmare", "Nightmare.js marker present", "bad"],
  ["isDomAutomation", "Chrome DOM-automation controller globals", "bad"],
  ["isMissingChromeObject", "Chromium without the browser-provided window.chrome object", "bad"],
  ["isEmptyPlugins", "Zero navigator.plugins on desktop Chromium", "bad"],
  ["isSoftwareRenderer", "SwiftShader / llvmpipe software GPU renderer", "bad"],
  ["isUserAgentDataMismatch", "User-Agent conflicts with Client Hints", "bad"],
  ["isNativeFunctionTampered", "Native functions or Navigator getters were patched", "bad"],
  ["isNavigatorIdentityInconsistent", "Navigator vendor, platform, product, or touch claims conflict with the UA", "bad"],
  ["isPluginArrayInconsistent", "Plugin or MIME arrays use non-native prototypes", "bad"],
  ["isIframeInconsistent", "A fresh iframe hands back the page's own window or navigator, or disagrees about webdriver", "bad"],
  ["isErrorStackAutomation", "Error stack contains an automation source marker", "bad"],
  ["isEngineInconsistent", "JavaScript engine identity conflicts with the browser the User-Agent claims", "bad"],
  ["isGpuPlatformMismatch", "WebGL renderer names a graphics backend the claimed platform cannot run", "bad"],
  ["isMediaQueryInconsistent", "The CSS resolution query contradicts the reported devicePixelRatio", "bad"],
  ["isScreenGeometryInconsistent", "Screen reports impossible geometry or colour depth", "bad"],
  ["isMissingProprietaryCodecs", "Chromium build without H.264 — an unbranded automation build", "bad"],
  ["isTimezoneInconsistent", "The IANA time zone Intl resolves contradicts the UTC offset Date reports", "bad"],
  ["isMissingGreaseBrand", "Client Hints brands omit the GREASE entry every Chromium build injects", "bad"],
  ["isCanvasNoiseInjected", "Two identical canvas renders read back different pixels", "bad"],
  ["isLanguageInconsistent", "navigator.language conflicts with navigator.languages", "bad"],
  ["isPluginMimeTypeInconsistent", "Plugin and MIME-type arrays disagree", "bad"],
  ["isSuspiciousResolution", "Screen smaller than any real device (136×170)", "bad"],
  ["isSuspiciousWindowDimensions", "Zero outer size, or no window chrome at the screen origin", "bad"],
  ["isDefaultAutomationViewport", "Screen or viewport matches an untouched automation default", "bad"],
  ["isSuspiciousHardware", "CPU and device-memory values are implausible or contradictory", "bad"],
  ["isZeroConnectionRtt", "Network Information reports zero RTT outside Android", "bad"],
  ["hasSparseCanvasNoise", "A solid canvas fill contains scattered, repeatable one-step edits", "bad"],
  ["isCanvasTampered", "A deterministic canvas pixel moved beyond display-pipeline tolerance on readback", "bad"],
  ["isUserAgentValid", "User agent has the Mozilla prefix and no known bot, scripting, or automation token", "good"],
  ["isWebGLSupported", "A WebGL context can be created (headless Chromium 139+ has none)", "good"],
  ["isModern", "Chrome 121+ / Firefox 128+ / Safari 16.4+", "good"],
  ["isShaderF16Supported", "WebGPU shader-f16 feature (Chromium only, async run)", "shader"],
  ["isCdpDetected", "CDP serialized an Error object (async run)", "async-bad"],
  ["isNotificationPermissionInconsistent", "Notification and Permissions API states contradict (async run)", "async-bad"],
  ["isHighEntropyUserAgentDataMismatch", "High-entropy Client Hints conflict with the UA (async run)", "async-bad"],
  ["isWorkerInconsistent", "The worker realm names a different operating system than the page (async run)", "async-bad"],
  ["isWebDriverInWorker", "Worker navigator exposes webdriver (async run)", "async-bad"],
  ["isWorkerWebGLInconsistent", "Worker and page WebGL identities disagree (async run)", "async-bad"],
  ["isCdpDetectedInWorker", "CDP serialized an Error inside a worker (async run)", "async-bad"],
  ["isMissingMediaDevices", "Desktop Chromium enumerated no audio or video devices (async run)", "async-bad"],
  ["isVoiceListInconsistent", "Installed speech voices contradict the claimed platform or browser brand (async run)", "async-bad"],
  ["isChromium", "Chromium-based browser — decides which checks apply", "info"],
];

const INSTANT_THRESHOLD = 0.5;
let instantFilter = "all";
let lastResult = null;

/** Ids of triggered signals whose weight is below the blocking threshold. */
function softSignalIds(result) {
  const soft = new Set();
  for (const signal of result.signals ?? []) {
    if (signal.triggered && signal.weight < INSTANT_THRESHOLD) {
      soft.add(signal.id);
    }
  }
  if (soft.has("isCdpDetected") || soft.has("isCdpDetectedInWorker")) {
    soft.add("isCdpDetected");
    soft.add("isCdpDetectedInWorker");
  }
  return soft;
}

function checkStatus(key, value, kind, soft) {
  if (kind === "info") {
    return {
      state: "na",
      result: typeof value === "boolean" ? String(value) : "n/a",
      verdict: "Informational",
    };
  }
  if (kind === "shader") {
    if (value === undefined) {
      return { state: "na", result: "n/a", verdict: "Run async check" };
    }
    if (value === null) {
      return { state: "na", result: "n/a", verdict: "Not available" };
    }
    if (value) {
      return { state: "pass", result: "true", verdict: "Not suspicious" };
    }
    return soft
      ? { state: "soft", result: "false", verdict: "Soft suspicious" }
      : { state: "flag", result: "false", verdict: "Suspicious" };
  }
  if (kind === "async-bad") {
    if (value === undefined) {
      return { state: "na", result: "n/a", verdict: "Run async check" };
    }
    if (value === null) {
      return { state: "na", result: "n/a", verdict: "Not available" };
    }
  }
  const flagged = kind === "good" ? !value : Boolean(value);
  const result = String(Boolean(value));
  if (!flagged) return { state: "pass", result, verdict: "Not suspicious" };
  return soft
    ? { state: "soft", result, verdict: "Soft suspicious" }
    : { state: "flag", result, verdict: "Suspicious" };
}

function countFlags(result) {
  const soft = softSignalIds(result);
  let flagged = 0;
  let softCount = 0;
  let total = 0;
  for (const [key, , kind] of CHECKS) {
    const { state } = checkStatus(key, result[key], kind, soft.has(key));
    if (state === "na") continue;
    total += 1;
    if (state === "flag") flagged += 1;
    if (state === "soft") softCount += 1;
  }
  return { flagged, softCount, triggered: flagged + softCount, total };
}

function renderChecks(result) {
  lastResult = result;
  const grid = $("check-grid");
  grid.replaceChildren();

  const soft = softSignalIds(result);
  const { triggered, softCount, total } = countFlags(result);
  const softNote = softCount ? ` (${softCount} soft)` : "";
  $("instant-count").textContent = `${triggered} suspicious${softNote} · ${total - triggered} not suspicious · ${total} checks`;

  let shown = 0;
  CHECKS.forEach(([key, desc, kind], index) => {
    const { state, result: resultText, verdict } = checkStatus(key, result[key], kind, soft.has(key));
    const isTriggered = state === "flag" || state === "soft";
    const visible =
      instantFilter === "all" ||
      (instantFilter === "flagged" && isTriggered) ||
      (instantFilter === "passed" && state === "pass");
    if (!visible) return;

    shown += 1;
    const card = document.createElement("article");
    const modifier = state === "flag" ? " check-card--flagged" : state === "soft" ? " check-card--soft" : "";
    card.className = `check-card${modifier}`;
    card.style.animationDelay = `${Math.min(index * 22, 400)}ms`;

    card.innerHTML = `
      <span class="check-card__name">${key}</span>
      <span class="check-card__result check-card__result--${state}">
        <span class="check-card__result-label">Result</span>
        <span class="check-card__result-value">${resultText}</span>
      </span>
      <span class="check-card__verdict check-card__verdict--${state}">${verdict}</span>
      <span class="check-card__desc">${desc}</span>
    `;
    grid.appendChild(card);
  });

  if (shown === 0) {
    const empty = document.createElement("p");
    empty.className = "check-grid__empty";
    empty.textContent =
      instantFilter === "flagged"
        ? "Nothing suspicious — this browser passes every instant check."
        : "No checks match this filter.";
    grid.appendChild(empty);
  }
}

function scoreText(result) {
  return (result.suspicionScore ?? 0).toFixed(2);
}

function automationText(result) {
  const assessment = result.automation;
  if (!assessment?.isAutomated) return "";
  if (result.hasSparseCanvasNoise && result.isVoiceListInconsistent && assessment.confidence === "low") return " · possible CloakBrowser (low confidence)";
  return ` · likely ${assessment.kind} (${assessment.confidence} confidence)`;
}

function updateHero(result) {
  const { triggered, softCount, total } = countFlags(result);
  const card = $("hero-verdict");
  const highlight = $("hero-highlight");
  card.classList.remove("scan-card--ok", "scan-card--bad");
  highlight.classList.remove("is-human", "is-bot");

  if (result.isLegitClient) {
    card.classList.add("scan-card--ok");
    highlight.classList.add("is-human");
    highlight.textContent = "probably human?";
    $("hero-verdict-text").textContent = "Looks human";
    $("hero-verdict-detail").textContent = triggered
      ? `Score ${scoreText(result)} — ${softCount} soft signal${softCount === 1 ? "" : "s"}, none blocking`
      : "Every instant check passed";
  } else {
    card.classList.add("scan-card--bad");
    highlight.classList.add("is-bot");
    highlight.textContent = "acting like a bot?";
    $("hero-verdict-text").textContent = "Automation suspected";
    $("hero-verdict-detail").textContent = `Score ${scoreText(result)} · ${triggered} of ${total} checks flagged`;
  }

  $("hero-stat-instant").textContent = total;
  $("hero-stat-flagged").textContent = triggered;
}

function applyInstant(result, detailWhenOk, detailWhenBad) {
  renderChecks(result);
  updateHero(result);
  setBanner(
    "instant",
    result.isLegitClient ? "ok" : "bad",
    result.isLegitClient
      ? "This browser is below the automation threshold"
      : "Instant checks flagged this browser",
    result.isLegitClient ? detailWhenOk : detailWhenBad,
  );
}

export function runInstant(detail = "", followUp = false) {
  const result = detectInstantClient(window);
  if (followUp && result.hasSparseCanvasNoise && result.isLegitClient) return runAsync();
  const { triggered, softCount } = countFlags(result);
  const passDetail =
    triggered === 0
      ? "detectInstantClient(window) — score 0.00, no signals"
      : `Score ${scoreText(result)} < 0.50 threshold · ${softCount} soft signal${softCount === 1 ? "" : "s"}`;
  applyInstant(
    result,
    detail || passDetail,
    detail || `Score ${scoreText(result)} ≥ 0.50 threshold${automationText(result)} — see the flagged cards below`,
  );
}

async function runAsync() {
  setBanner("instant", "pending", "Running async checks…", "Checking WebGPU, CDP, permissions, Client Hints, and workers");
  const result = await detectInstantClientAsync(window);
  const shader =
    result.isShaderF16Supported === null
      ? "WebGPU check not applicable in this browser"
      : `WebGPU shader-f16: ${result.isShaderF16Supported ? "supported" : "missing"}`;
  applyInstant(
    result,
    `Score ${scoreText(result)} · ${shader}`,
    `Score ${scoreText(result)} · ${shader}${automationText(result)}`,
  );
}

$("run-instant").addEventListener("click", () => runInstant());
$("copy-detection").addEventListener("click", (event) => {
  if (!lastResult) runInstant();
  copyText(JSON.stringify({
    version: VERSION,
    url: location.href,
    navigator: {
      userAgent: navigator.userAgent,
      appVersion: navigator.appVersion,
      platform: navigator.platform,
      webdriver: navigator.webdriver,
      brands: navigator.userAgentData?.brands,
    },
    result: lastResult,
  }, null, 2), event.currentTarget);
});
$("run-async").addEventListener("click", () => {
  runAsync();
});

for (const chip of document.querySelectorAll("[data-filter]")) {
  chip.addEventListener("click", () => {
    for (const other of document.querySelectorAll("[data-filter]")) other.classList.remove("chip--on");
    chip.classList.add("chip--on");
    instantFilter = chip.dataset.filter;
    if (lastResult) renderChecks(lastResult);
  });
}

/* bot simulation */

function showReset() {
  $("sim-reset").hidden = false;
}

$("sim-webdriver").addEventListener("click", (event) => {
  Object.defineProperty(navigator, "webdriver", { get: () => true, configurable: true });
  event.currentTarget.disabled = true;
  showReset();
  runInstant("Injected navigator.webdriver = true — this is what Selenium and Puppeteer expose");
});

$("sim-playwright").addEventListener("click", (event) => {
  window.__playwright = { demo: true };
  event.currentTarget.disabled = true;
  showReset();
  runInstant("Injected window.__playwright — a classic automation artifact");
});

$("sim-reset").addEventListener("click", () => location.reload());
