import { aggregateServerSuspicionScore, DEFAULT_SERVER_THRESHOLD, detectServerClient } from "./edge.js";
import { $, paintMeter, setBanner } from "./ui.js";

const SERVER_CHROME_UA =
  "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0.0.0 Safari/537.36";
const SERVER_SAFARI_UA =
  "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_5) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.4 Safari/605.1.15";
const PRESET_CONTEXTS = {
  clean: {
    clientIp: "84.212.7.19",
    ipCountry: "NO",
    ipTimezone: "Europe/Oslo",
    clientTimezone: "Europe/Oslo",
    userAgent: SERVER_CHROME_UA,
    tlsFingerprint: "cd08e31494f9531f560d64c695473da9",
  },
  "curl-aws": {
    clientIp: "3.0.0.1",
    isDatacenterIp: true,
    userAgent: "curl/8.5.0",
  },
  "stealth-vpn": {
    clientIp: "45.86.200.14",
    ipCountry: "BR",
    ipTimezone: "America/Sao_Paulo",
    clientTimezone: "Asia/Singapore",
    userAgent: SERVER_CHROME_UA,
    acceptLanguage: "en-GB,en;q=0.9",
    tlsFingerprint: "cd08e31494f9531f560d64c695473da9",
    isDatacenterIp: true,
  },
  relay: {
    clientIp: "172.224.226.10",
    ipCountry: "GB",
    ipTimezone: "Europe/London",
    clientTimezone: "Europe/London",
    userAgent: SERVER_SAFARI_UA,
    tlsFingerprint: "773906b0efdefa24a7f2b8eb6985bf37",
    isIcloudPrivateRelay: true,
  },
};

// Presets score real inputs. Custom selections explore independent signal combinations.
const signals = detectServerClient({}).signals;
const selected = new Set();

function renderServer() {
  const context = PRESET_CONTEXTS[$("preset-select").value];
  const result = context ? detectServerClient(context) : null;
  if (result) {
    selected.clear();
    for (const signal of result.signals) {
      if (signal.triggered) selected.add(signal.id);
    }
  }
  const active = (result?.signals ?? signals).filter((signal) => selected.has(signal.id));
  const score = result?.suspicionScore ?? aggregateServerSuspicionScore(
    active.map((signal) => ({ ...signal, triggered: true })),
  );
  const legit = result?.isLegitClient ?? score < DEFAULT_SERVER_THRESHOLD;
  paintMeter("server-score-fill", "server-score-value", score, DEFAULT_SERVER_THRESHOLD);
  setBanner(
    "server",
    legit ? "ok" : "bad",
    legit ? "Legit client" : "Request blocked",
    active.length === 0 ? "No signals triggered" : active.map((signal) => signal.id).join(", "),
  );
  for (const { id } of signals) {
    const row = $(`toggle-${id}`);
    row.classList.toggle("toggle-row--on", selected.has(id));
    row.querySelector(".switch").setAttribute("aria-checked", String(selected.has(id)));
  }
  $("server-json").textContent = JSON.stringify({
    context,
    suspicionScore: score,
    isLegitClient: legit,
    signals: active.map(({ id, weight, confidence }) => ({ id, weight, confidence })),
  }, null, 2);
}

function buildServerToggles() {
  const list = $("server-toggles");
  for (const signal of signals) {
    const item = document.createElement("li");
    item.className = "toggle-row";
    item.id = `toggle-${signal.id}`;
    item.innerHTML = `
      <button class="switch" role="switch" aria-checked="false" aria-label="Toggle ${signal.id}"></button>
      <span class="toggle-row__text">
        <span class="toggle-row__id">${signal.id}</span>
        <span class="toggle-row__desc">${signal.description} · ${signal.confidence} confidence</span>
      </span>
      <span class="toggle-row__weight">w ${signal.weight.toFixed(2)}</span>
    `;
    item.querySelector(".switch").addEventListener("click", () => {
      if (selected.has(signal.id)) selected.delete(signal.id);
      else selected.add(signal.id);
      $("preset-select").value = "custom";
      renderServer();
    });
    list.appendChild(item);
  }
}

$("preset-select").addEventListener("change", renderServer);
const threshold = $("server-threshold");
threshold.style.setProperty("--at", DEFAULT_SERVER_THRESHOLD * 100 + "%");
threshold.firstElementChild.textContent = DEFAULT_SERVER_THRESHOLD.toFixed(2) + " threshold";
buildServerToggles();
renderServer();
