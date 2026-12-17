import { collectFrontendFingerprint, compareFrontendFingerprints, getFrontendDeviceProfile, identify, STORAGE_TOKEN_COOKIE, STORAGE_TOKEN_KEY } from "./browser.js";
import { browserComparison, DEMO_ENDPOINT, demoFetch, loadDemoServer } from "./demo-server.js";
import { $ } from "./ui.js";

let lastEvent;

function formatTime(timestamp) {
  return new Date(timestamp).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit", second: "2-digit" });
}

const MATCH_TEXT = {
  new: "First visit for this visitor ID",
  storage: "Recognised by its first-party token",
  fingerprint: "Recognised by device fingerprint alone",
};

function smartItem(name, value, tone = "ok") {
  const item = document.createElement("li");
  item.className = `smart${tone === "hit" ? " smart--hit" : tone === "bad" ? " smart--bad" : ""}`;
  const label = document.createElement("span");
  label.className = "smart__name";
  label.textContent = name;
  const text = document.createElement("span");
  text.className = "smart__value";
  text.textContent = value;
  item.append(label, text);
  return item;
}

function renderSmartSignals(signals) {
  const velocity = signals.velocity;
  const list = $("device-smart");
  list.replaceChildren(
    smartItem("Bot", signals.bot.result === "bad" ? `detected · ${signals.bot.automationKind}` : signals.bot.result === "good" ? "verified crawler" : "not detected", signals.bot.result === "bad" ? "bad" : "ok"),
    smartItem("Incognito", signals.incognito === null ? "unknown" : signals.incognito ? "yes" : "no", signals.incognito ? "hit" : "ok"),
    smartItem("Privacy browser", signals.privacyBrowser ?? "none", signals.privacyBrowser ? "hit" : "ok"),
    smartItem("Tampering", signals.tampering.detected ? signals.tampering.signals.join(", ") : "none", signals.tampering.detected ? "hit" : "ok"),
    smartItem("Virtual machine", signals.virtualMachine ? "likely" : "no", signals.virtualMachine ? "hit" : "ok"),
    smartItem(
      "VPN / proxy",
      signals.vpn.detected || signals.proxy ? "detected" : signals.ipInfo.ip ? "no" : "needs your server (no IP here)",
      signals.vpn.detected || signals.proxy ? "hit" : "ok",
    ),
    smartItem("Visits · 24 h", String(velocity.events["24h"])),
    smartItem("Accounts per visitor · 24 h", String(velocity.distinctLinkedId["24h"]), velocity.distinctLinkedId["24h"] > 2 ? "hit" : "ok"),
  );
}

const signalLabels = {
  gpuAdapter: "WebGPU adapter", gpuFeatures: "WebGPU features", gpuLimits: "WebGPU limits",
  webgl: "WebGL renderer", webglParams: "WebGL capabilities", audio: "Offline audio",
  filterResponse: "Audio filter", canvas: "Canvas", fonts: "Fonts", screen: "Display",
  mediaQueries: "Media queries", touch: "Touch", hardware: "Hardware", math: "Math",
  architecture: "Architecture", languages: "Languages", intl: "Intl", formats: "Regional formats",
  audioCodecs: "Audio codecs", videoCodecs: "Video codecs",
};

let previousFingerprint;

function renderFingerprint(current) {
  const prior = previousFingerprint;
  previousFingerprint = current;
  const summary = $("fingerprint-summary");
  const list = $("fingerprint-signals");
  list.replaceChildren();
  $("device-fingerprint").textContent = current?.deviceFingerprint ?? "unavailable";
  if (!current) {
    summary.textContent = "Not enough data for a detailed fingerprint.";
    return;
  }
  const comparison = prior && compareFrontendFingerprints(prior, current);
  const names = Object.keys(signalLabels);
  summary.textContent = `${Object.keys(current.signals).length} of ${names.length} readings available`;
  if (comparison?.similarity != null) {
    summary.textContent += ` · ${Math.round(comparison.similarity * 100)}% similarity to the previous scan`;
  }
  for (const name of names) {
    const digest = current.signals[name];
    const changed = comparison?.changed.includes(name);
    const same = comparison?.matched.includes(name);
    const item = document.createElement("li");
    const code = document.createElement("code");
    code.textContent = digest ? digest.slice(0, 8) : "unavailable";
    if (digest) code.title = digest;
    const state = document.createElement("span");
    state.textContent = changed ? "Changed" : same ? "Same" : "";
    item.append(signalLabels[name], state, code);
    if (changed) item.className = "changed";
    list.append(item);
  }
}

function renderDevice(event, note) {
  const previous = lastEvent;
  lastEvent = event;

  const id = $("device-visitor-id");
  id.textContent = event.visitorId;
  id.classList.remove("is-flash");
  void id.offsetWidth;
  id.classList.add("is-flash");
  $("device-id").textContent = event.deviceId ?? "unavailable";
  $("device-group-confidence").textContent = event.deviceId
    ? "Calculated in this browser · similar devices can share this ID"
    : "This browser did not expose enough signals for a device fingerprint.";
  const profile = getFrontendDeviceProfile(window);
  $("device-inputs").textContent = profile
    ? JSON.stringify(profile, null, 2)
    : "Required inputs unavailable";
  $("hero-stat-visitor").textContent = event.deviceId?.slice(0, 12) ?? "–";
  $("hero-stat-visitor").title = event.deviceId ?? "";

  const meta = $("device-match");
  const sameAfterWipe = note === "wipe" && previous && previous.visitorId === event.visitorId;
  meta.classList.toggle("is-good", Boolean(sameAfterWipe));
  meta.textContent = sameAfterWipe
    ? "Same visitor ID after wiping the cookie and localStorage token"
    : MATCH_TEXT[event.matchedBy];

  $("device-confidence").textContent = `${Math.round(event.confidence * 100)}%`;
  $("device-visits").textContent = event.visitCount;
  $("device-matched-by").textContent = event.matchedBy;
  $("device-suspect").textContent = `${event.smartSignals.suspectScore}/100`;
  renderSmartSignals(event.smartSignals);
  $("device-json").textContent = JSON.stringify(event, null, 2);

  const row = document.createElement("li");
  const time = document.createElement("time");
  time.textContent = formatTime(event.timestamp);
  const what = document.createElement("span");
  const label = note === "wipe" ? "after wipe" : note === "forget" ? "after forget" : note === "load" ? "page load" : "again";
  const shortId = document.createElement("code");
  shortId.textContent = event.visitorId.slice(0, 12) + "…";
  what.append(label + " · ", shortId, " via " + event.matchedBy);
  const verdict = document.createElement("span");
  if (previous) {
    const same = previous.visitorId === event.visitorId;
    verdict.className = same ? "same" : "changed";
    verdict.textContent = same ? "same ID" : "new ID";
  } else {
    verdict.textContent = `${Math.round(event.confidence * 100)}%`;
  }
  row.append(time, what, verdict);
  const log = $("device-log");
  log.prepend(row);
  if (log.childElementCount > 25) log.lastElementChild.remove();
}

export async function runIdentify(note) {
  const buttons = ["device-identify", "device-wipe", "device-forget"].map($);
  buttons.forEach((button) => (button.disabled = true));
  let captured = null;
  try {
    await identify(window, {
      endpoint: DEMO_ENDPOINT,
      fetch: demoFetch("you", (step) => {
        if (step.type === "identify") captured = step;
      }),
    });
    if (captured) {
      renderDevice(captured.result.event, note);
      $("fingerprint-summary").textContent = "Checking graphics, sound and media…";
      if (note === "forget") previousFingerprint = undefined;
      renderFingerprint(await collectFrontendFingerprint(window, captured.components));
    }
  } catch (error) {
    $("device-id").textContent = "unavailable";
    $("device-group-confidence").textContent = "";
    renderFingerprint(null);
    $("device-visitor-id").textContent = "unavailable";
    $("device-match").textContent = `The identification engine could not load here (${error.message}).`;
  } finally {
    buttons.forEach((button) => (button.disabled = false));
  }
}

function wipeClientIdentifiers() {
  try {
    localStorage.removeItem(STORAGE_TOKEN_KEY);
  } catch {
    /* blocked storage */
  }
  document.cookie = `${STORAGE_TOKEN_COOKIE}=; Max-Age=0; Path=/; SameSite=Lax`;
}

$("device-identify").addEventListener("click", () => runIdentify("again"));
$("device-wipe").addEventListener("click", () => {
  wipeClientIdentifiers();
  runIdentify("wipe");
});
$("device-forget").addEventListener("click", async () => {
  const current = lastEvent;
  if (current) {
    const { intel, persist } = await loadDemoServer();
    await intel.deleteVisitor(current.visitorId);
    await persist(current.visitorId);
  }
  wipeClientIdentifiers();
  runIdentify("forget");
});

function comparisonRow(browser, event, first = false) {
  const row = document.createElement("div");
  const name = document.createElement("strong");
  const logo = document.createElement("img");
  logo.src = browser === "Chrome" ? "./chrome.svg" : "./safari.png";
  logo.alt = "";
  name.append(logo, browser);
  row.className = first ? "chrome" : "safari";
  row.append(name);
  for (const [label, value] of [
    ["Visitor ID", event.visitorId],
    ["Device ID", event.deviceId],
    [first ? "Device confidence · first visit" : "Device confidence", Math.round(event.deviceConfidence * 100) + "%"],
  ]) {
    const cell = document.createElement("div");
    const code = document.createElement("code");
    code.textContent = value;
    cell.append(label, code);
    row.append(cell);
  }
  return row;
}

const presets = {
  same: { fonts: true, screen: true, network: true },
  weak: { fonts: false, screen: true, network: true },
  different: { fonts: false, screen: false, network: true },
};

function animateComparison() {
  if (matchMedia("(prefers-reduced-motion: reduce)").matches) return;
  const stage = $("comparison-stage");
  stage.classList.remove("scanning");
  void stage.offsetWidth;
  stage.classList.add("scanning");
}

async function showComparison() {
  const modes = $("comparison-mode").querySelectorAll("button");
  const inputs = $("comparison-inputs").querySelectorAll("button");
  const result = $("comparison-result");
  const stage = $("comparison-stage");
  let revision = 0;
  const compare = browserComparison();

  async function render(settings) {
    const current = ++revision;
    for (const button of modes) {
      const active = Object.entries(presets[button.value]).every(([key, value]) => settings[key] === value);
      button.setAttribute("aria-pressed", String(active));
    }
    for (const button of inputs) button.setAttribute("aria-pressed", String(settings[button.value]));
    try {
      const run = await compare;
      const { chrome, safari } = await run(settings);
      if (current !== revision) return;
      const shared = safari.deviceId === chrome.deviceId;
      const percent = Math.round(safari.deviceConfidence * 100);
      $("comparison-rows").replaceChildren(comparisonRow("Chrome", chrome, true), comparisonRow("Safari", safari));
      stage.dataset.match = !shared ? "none" : percent === 20 ? "weak" : "shared";
      $("comparison-score").textContent = percent + "%";
      $("comparison-arc").style.strokeDashoffset = 100 - percent;
      result.textContent = shared ? "Two visitors, one device ID" : "Two visitors, two device IDs";
      $("comparison-reason").textContent = !shared
        ? settings.screen ? "Different fonts and IP addresses leave too little evidence." : "The screen dimensions differ, so neither matching rule applies."
        : percent === 20
          ? "Fonts differ. A recent visit on the same IP gives a weak match."
          : "The device profile and three of five supporting signals agree.";
      if (current > 1) animateComparison();
    } catch {
      if (current !== revision) return;
      result.textContent = "The comparison engine could not load in this browser.";
    }
  }

  for (const button of modes) button.addEventListener("click", () => render(presets[button.value]));
  for (const button of inputs) {
    button.addEventListener("click", () => {
      const settings = Object.fromEntries([...inputs].map((input) => [input.value, input.getAttribute("aria-pressed") === "true"]));
      settings[button.value] = !settings[button.value];
      render(settings);
    });
  }
  await render(presets.same);
  const observer = new IntersectionObserver(([entry]) => {
    if (entry.isIntersecting) {
      animateComparison();
      observer.disconnect();
    }
  }, { threshold: 0.35 });
  observer.observe(stage);
}

showComparison();
