import { identify, STORAGE_TOKEN_COOKIE, STORAGE_TOKEN_KEY } from "./browser.js";
import { browserComparison, DEMO_ENDPOINT, demoFetch, loadDemoServer } from "./demo-server.js";
import { $ } from "./ui.js";

let lastEvent;
let pairingCode;
let profile;

// Only the random device ID and a short-lived profile checksum leave this
// browser via explicit copy. Never transfer a storage token or visitor record.
function pairingProfile(components) {
  const os = components.browser?.split("/")[1];
  const screenSize = components.screen?.split("x").slice(0, 2).join("x");
  const fields = [os, screenSize, components.timezone, components.touch];
  return fields.every(Boolean) && os !== "other" ? fields : null;
}

async function makeCode(deviceId, expires, fields) {
  const prefix = `bs1.${deviceId}.${expires}`;
  const bytes = new TextEncoder().encode(JSON.stringify([prefix, ...fields]));
  const hash = new Uint8Array(await crypto.subtle.digest("SHA-256", bytes));
  return prefix + "." + Array.from(hash.slice(0, 12), (value) => value.toString(16).padStart(2, "0")).join("");
}

function setBusy(busy) {
  for (const id of ["device-identify", "device-wipe", "device-forget"]) $(id).disabled = busy;
  $("pair-submit").disabled = busy || !profile;
  $("pair-copy").disabled = busy || !pairingCode;
}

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

function renderDevice(event, note, paired) {
  const previous = lastEvent;
  lastEvent = event;

  const id = $("device-visitor-id");
  id.textContent = event.visitorId;
  id.classList.remove("is-flash");
  void id.offsetWidth;
  id.classList.add("is-flash");
  $("device-id").textContent = event.deviceId;
  $("device-group-confidence").textContent = paired
    ? "Manually paired · no automatic confidence score"
    : event.deviceConfidence
      ? `Local signal agreement · ${Math.round(event.deviceConfidence * 100)}% · this browser only`
      : "Local device ID · this browser only";
  $("hero-stat-visitor").textContent = event.deviceId.slice(0, 8);
  $("hero-stat-visitor").title = event.deviceId;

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
  const label = { wipe: "after wipe", forget: "after forget", load: "page load", pair: "paired" }[note] ?? "again";
  const shortId = document.createElement("code");
  shortId.textContent = event.visitorId.slice(0, 12) + "…";
  what.append(label + " · ", shortId, " via " + event.matchedBy);
  const verdict = document.createElement("span");
  if (previous) {
    const same = previous.visitorId === event.visitorId;
    verdict.className = same ? "same" : "changed";
    verdict.textContent = same ? "same visitor" : "new visitor";
  } else {
    verdict.textContent = `${Math.round(event.confidence * 100)}%`;
  }
  row.append(time, what, verdict);
  const log = $("device-log");
  log.prepend(row);
  if (log.childElementCount > 25) log.lastElementChild.remove();
}

export async function runIdentify(note) {
  setBusy(true);
  $("pair-status").textContent = "";
  pairingCode = null;
  profile = null;
  let captured = null;
  try {
    await identify(window, {
      endpoint: DEMO_ENDPOINT,
      fetch: demoFetch("you", (step) => {
        if (step.type === "identify") captured = step;
      }),
    });
    if (captured) {
      const { event } = captured.result;
      const { intel } = await loadDemoServer();
      const record = await intel.getVisitor(event.visitorId);
      renderDevice(event, note, record?.deviceLinkConfidence === 0);
      profile = pairingProfile(captured.components);
      if (profile) pairingCode = await makeCode(event.deviceId, Date.now() + 600000, profile);
      if (!pairingCode) $("pair-status").textContent = "Not enough device signals to pair browsers.";
    }
  } catch (error) {
    $("device-id").textContent = "unavailable";
    $("device-visitor-id").textContent = "unavailable";
    $("device-match").textContent = `The identification engine could not load here (${error.message}).`;
  } finally {
    setBusy(false);
  }
}

$("pair-copy").addEventListener("click", async () => {
  const status = $("pair-status");
  if (Number(pairingCode.split(".")[2]) <= Date.now()) {
    status.textContent = "Choose Identify again to refresh the expired code.";
    return;
  }
  try {
    await navigator.clipboard.writeText(pairingCode);
    status.textContent = "Copied. Paste in your other browser before " + formatTime(Number(pairingCode.split(".")[2])) + ".";
  } catch {
    $("pair-code").value = pairingCode;
    $("pair-code").select();
    status.textContent = "Copy the selected code manually.";
  }
});

$("pair-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  const status = $("pair-status");
  if (!profile || $("pair-submit").disabled) return;
  const code = $("pair-code").value.trim();
  const match = /^bs1\.([A-Za-z0-9_-]{20})\.(\d{13})\.[a-f0-9]{24}$/.exec(code);
  if (!match || Number(match[2]) <= Date.now() || Number(match[2]) > Date.now() + 600000) {
    status.textContent = "Invalid or expired code. Copy a fresh code from your other browser.";
    return;
  }
  if (match[1] === lastEvent.deviceId) {
    status.textContent = "This browser already uses that device ID.";
    return;
  }
  setBusy(true);
  try {
    if (await makeCode(match[1], match[2], profile) !== code) {
      status.textContent = "Code or device mismatch. Check the screen, OS, time zone and touch settings.";
      return;
    }
    const { store, persist } = await loadDemoServer();
    const record = await store.getVisitor(lastEvent.visitorId);
    if (!record) throw new Error("Missing visitor");
    await store.saveVisitor({ ...record, deviceId: match[1], deviceLinkConfidence: 0 });
    await persist(record.visitorId);
    $("pair-code").value = "";
    await runIdentify("pair");
    status.textContent = lastEvent.deviceId === match[1]
      ? "Paired. The device ID matches your other browser."
      : "Pairing failed. Identify again and retry.";
  } catch {
    status.textContent = "Pairing failed. Identify again and retry.";
  } finally {
    setBusy(false);
  }
});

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
