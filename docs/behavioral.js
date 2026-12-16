import { buildBehavioralSignals, createBehavioralClientDetector } from "./browser.js";
import { $, paintMeter, setBanner } from "./ui.js";

const canvas = $("trail-canvas");
const ctx = canvas.getContext("2d");
const TRAIL_WINDOW_MS = 6_000;

const trail = [];
const marks = []; // clicks & synthetic events
const counts = { moves: 0, scrolls: 0, keys: 0, clicks: 0, touches: 0, synthetic: 0 };
let trailSequence = 0;

function sizeCanvas() {
  const dpr = window.devicePixelRatio || 1;
  const rect = canvas.getBoundingClientRect();
  canvas.width = Math.round(rect.width * dpr);
  canvas.height = Math.round(rect.height * dpr);
  ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
}

new ResizeObserver(sizeCanvas).observe(canvas);

function toCanvas(clientX, clientY) {
  const rect = canvas.getBoundingClientRect();
  return {
    x: (clientX / window.innerWidth) * rect.width,
    y: (clientY / window.innerHeight) * rect.height,
  };
}

function bumpCounter(id, key) {
  counts[key] += 1;
  $(id).textContent = counts[key];
}

window.addEventListener(
  "mousemove",
  (event) => {
    bumpCounter("count-moves", "moves");
    if (!event.isTrusted) bumpCounter("count-synthetic", "synthetic");
    trail.push({ ...toCanvas(event.clientX, event.clientY), t: performance.now(), trusted: event.isTrusted, seq: trailSequence });
    trailSequence += 1;
    if (trail.length > 600) trail.shift();
  },
  { passive: true },
);

// Touch draws the same trail as the mouse, so a phone or tablet shows a real
// gesture path instead of an empty canvas. Only single-finger activity is
// plotted; pinch and rotate interleave contacts and would zig-zag.
function recordTouch(event) {
  bumpCounter("count-touches", "touches");
  if (!event.isTrusted) bumpCounter("count-synthetic", "synthetic");
  if (event.touches.length !== 1) return;
  const point = event.changedTouches[0];
  if (!point) return;
  trail.push({ ...toCanvas(point.clientX, point.clientY), t: performance.now(), trusted: event.isTrusted, seq: trailSequence });
  trailSequence += 1;
  if (trail.length > 600) trail.shift();
}

window.addEventListener("touchstart", recordTouch, { passive: true });
window.addEventListener("touchmove", recordTouch, { passive: true });

window.addEventListener(
  "click",
  (event) => {
    bumpCounter("count-clicks", "clicks");
    if (!event.isTrusted) bumpCounter("count-synthetic", "synthetic");
    marks.push({ ...toCanvas(event.clientX, event.clientY), t: performance.now(), trusted: event.isTrusted });
  },
  { passive: true },
);

window.addEventListener("wheel", (event) => {
  bumpCounter("count-scrolls", "scrolls");
  if (!event.isTrusted) bumpCounter("count-synthetic", "synthetic");
}, { passive: true });

window.addEventListener("keydown", (event) => {
  bumpCounter("count-keys", "keys");
  if (!event.isTrusted) bumpCounter("count-synthetic", "synthetic");
}, { passive: true });

function cssVar(name) {
  return getComputedStyle(document.documentElement).getPropertyValue(name).trim();
}

function drawCheckpoint(point, color, alpha, radius) {
  ctx.globalAlpha = alpha;
  ctx.fillStyle = color;
  ctx.beginPath();
  ctx.arc(point.x, point.y, radius, 0, Math.PI * 2);
  ctx.fill();
}

function drawTrail() {
  const rect = canvas.getBoundingClientRect();
  ctx.clearRect(0, 0, rect.width, rect.height);
  const now = performance.now();

  while (trail.length && now - trail[0].t > TRAIL_WINDOW_MS) trail.shift();
  while (marks.length && now - marks[0].t > TRAIL_WINDOW_MS) marks.shift();

  const accent = cssVar("--accent") || "#2a78d6";
  const bad = cssVar("--bad") || "#d03b3b";

  // path
  for (let i = 1; i < trail.length; i += 1) {
    const a = trail[i - 1];
    const b = trail[i];
    if (b.t - a.t > 400) continue; // gap — pointer left the window
    const age = (now - b.t) / TRAIL_WINDOW_MS;
    ctx.strokeStyle = b.trusted ? accent : bad;
    ctx.globalAlpha = Math.max(0, 1 - age) * 0.85;
    ctx.lineWidth = 2;
    ctx.lineCap = "round";
    ctx.beginPath();
    ctx.moveTo(a.x, a.y);
    ctx.lineTo(b.x, b.y);
    ctx.stroke();
  }

  // movement checkpoints
  for (const point of trail) {
    if (point.seq % 8 !== 0) continue;
    const age = (now - point.t) / TRAIL_WINDOW_MS;
    const alpha = Math.max(0, 1 - age) * 0.42;
    drawCheckpoint(point, point.trusted ? accent : bad, alpha, point.trusted ? 1.7 : 2.1);
  }

  // clicks
  for (const mark of marks) {
    const age = (now - mark.t) / TRAIL_WINDOW_MS;
    ctx.globalAlpha = Math.max(0, 1 - age);
    ctx.strokeStyle = mark.trusted ? accent : bad;
    ctx.lineWidth = mark.trusted ? 2.5 : 3.5;
    ctx.beginPath();
    ctx.arc(mark.x, mark.y, 8 + age * 12, 0, Math.PI * 2);
    ctx.stroke();
  }

  ctx.globalAlpha = 1;
  requestAnimationFrame(drawTrail);
}

requestAnimationFrame(drawTrail);

/* ===================== behavioral — observation ========================= */

const SCORE_THRESHOLD = 0.55;
let observing = false;

function renderSignals(result) {
  const list = $("signal-list");
  list.replaceChildren();
  for (const signal of result.signals) {
    const item = document.createElement("li");
    item.className = `signal${signal.triggered ? " signal--hit" : ""}`;
    item.innerHTML = `
      <span class="signal__id">${signal.id}</span>
      <span class="signal__state">${signal.triggered ? "hit" : "clear"}</span>
      <span class="signal__meta">
        ${signal.description} · weight ${signal.weight.toFixed(2)}
        <span class="signal__weight" style="--w: ${signal.weight * 100}%" aria-hidden="true"></span>
      </span>
    `;
    list.appendChild(item);
  }
}

function renderBehavioralResult(result, live = false) {
  paintMeter("score-fill", "score-value", result.suspicionScore, SCORE_THRESHOLD);
  renderSignals(result);

  if (live) return;

  const hits = result.signals.filter((signal) => signal.triggered).length;
  const c = result.sampleCounts;
  setBanner(
    "behavioral",
    result.isLegitClient ? "ok" : "bad",
    result.isLegitClient ? "Interaction looks human" : "Interaction looks scripted",
    `${(result.observationMs / 1000).toFixed(1)}s observed · ${c.mouseMoves} moves, ${c.scrolls} scrolls, ` +
      `${c.keyPresses} keys, ${c.clicks} clicks · ${hits} signal${hits === 1 ? "" : "s"} hit · ` +
      `confidence ${result.confidence}`,
  );

  const heroScore = $("hero-stat-score");
  heroScore.textContent = result.suspicionScore.toFixed(2);
  heroScore.style.color = result.isLegitClient ? "" : `var(--bad-text)`;
}

async function observe(durationMs = 5_000) {
  if (observing) return null;
  observing = true;

  const button = $("observe-btn");
  button.disabled = true;
  setBanner("behavioral", "pending", "Observing…", "Move or swipe, scroll, tap, and type like you normally would");

  // Defer until the click that triggered us has finished dispatching.
  await new Promise((resolve) => setTimeout(resolve, 0));

  const detector = createBehavioralClientDetector({
    context: window,
    scoreThreshold: SCORE_THRESHOLD,
    pollIntervalMs: 250,
    onUpdate: (live) => renderBehavioralResult(live, true),
  });

  const started = performance.now();
  const label = button.textContent;
  const tick = setInterval(() => {
    const left = Math.max(0, durationMs - (performance.now() - started));
    button.textContent = `Observing… ${(left / 1000).toFixed(1)}s`;
  }, 100);

  try {
    const result = await detector.observe(durationMs);
    renderBehavioralResult(result);
    return result;
  } finally {
    clearInterval(tick);
    button.textContent = label;
    button.disabled = false;
    observing = false;
  }
}

$("observe-btn").addEventListener("click", () => {
  observe();
});

/* replay a scripted interaction — every dispatched event is synthetic
   (isTrusted === false), exactly like a naive bot driving the page via JS */

async function replayBotScript() {
  const button = $("replay-bot");
  button.disabled = true;

  const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));
  const observation = observe(4_000);

  await sleep(300);

  // perfectly linear mouse sweep
  const startX = window.innerWidth * 0.15;
  const startY = window.innerHeight * 0.7;
  for (let step = 0; step <= 24; step += 1) {
    window.dispatchEvent(
      new MouseEvent("mousemove", {
        clientX: startX + step * (window.innerWidth * 0.02),
        clientY: startY - step * 6,
        bubbles: true,
      }),
    );
    await sleep(16);
  }

  // metronome scrolling
  for (let step = 0; step < 6; step += 1) {
    window.dispatchEvent(new WheelEvent("wheel", { deltaY: 120, bubbles: true }));
    await sleep(90);
  }

  // robotic typing into the visible sample field
  const typingInput = $("type-input");
  typingInput.value = "";
  typingInput.focus();
  for (const char of "bot typing") {
    typingInput.value += char;
    typingInput.dispatchEvent(new KeyboardEvent("keydown", { key: char, bubbles: true }));
    typingInput.dispatchEvent(new InputEvent("input", { data: char, inputType: "insertText", bubbles: true }));
    await sleep(35);
  }

  // click with no organic mouse path
  window.dispatchEvent(
    new MouseEvent("click", { clientX: window.innerWidth * 0.8, clientY: startY, bubbles: true }),
  );

  await observation;
  button.disabled = false;
}

$("replay-bot").addEventListener("click", () => {
  replayBotScript();
});

sizeCanvas();
// show the full (untriggered) signal set from the real library up front
renderSignals({
  signals: buildBehavioralSignals({
    mouseMoves: [],
    scrolls: [],
    keyPresses: [],
    clicks: [],
    observationMs: 0,
  }),
});
