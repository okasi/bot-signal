import { identify, STORAGE_TOKEN_COOKIE, STORAGE_TOKEN_KEY } from "./browser.js";
import { DEMO_ENDPOINT, demoFetch, loadDemoServer } from "./demo-server.js";
import { $ } from "./ui.js";

let lastEvent;

function formatTime(timestamp) {
  return new Date(timestamp).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit", second: "2-digit" });
}

const MATCH_TEXT = {
  new: "First visit: new device registered",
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
    smartItem("Accounts on device · 24 h", String(velocity.distinctLinkedId["24h"]), velocity.distinctLinkedId["24h"] > 2 ? "hit" : "ok"),
  );
}

function renderDevice(event, note) {
  const previous = lastEvent;
  lastEvent = event;

  const id = $("device-visitor-id");
  id.textContent = event.visitorId;
  id.classList.remove("is-flash");
  void id.offsetWidth;
  id.classList.add("is-flash");
  $("hero-stat-visitor").textContent = event.visitorId.slice(0, 8);
  $("hero-stat-visitor").title = event.visitorId;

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
        if (step.type === "identify") captured = step.result.event;
      }),
    });
    if (captured) renderDevice(captured, note);
  } catch (error) {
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
