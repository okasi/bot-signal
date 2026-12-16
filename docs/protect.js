import { collectDeviceSignals, protect } from "./browser.js";
import { DEMO_ENDPOINT, SCENARIOS, demoFetch, loadDemoServer, simulation } from "./demo-server.js";
import { $, setBanner } from "./ui.js";

let protectScenario = "you";

function addStep(tone, title, detail) {
  const item = document.createElement("li");
  item.className = `is-${tone}`;
  const strong = document.createElement("strong");
  strong.textContent = title;
  const span = document.createElement("span");
  span.textContent = detail;
  item.append(strong, span);
  $("protect-timeline").append(item);
}

function selectScenario(key) {
  protectScenario = key;
  resetProtection();
  for (const chip of document.querySelectorAll("[data-scenario]")) {
    const on = chip.dataset.scenario === key;
    chip.classList.toggle("chip--on", on);
    chip.setAttribute("aria-pressed", String(on));
  }
  $("protect-scenario-desc").textContent = SCENARIOS[key].desc;
}

for (const chip of document.querySelectorAll("[data-scenario]")) {
  chip.addEventListener("click", () => selectScenario(chip.dataset.scenario));
}

function resetProtection() {
  const action = $("protect-action").value;
  $("protect-code-action").textContent = JSON.stringify(action);
  $("protect-submit").textContent = "Test " + action;
  $("protect-timeline").replaceChildren();
  setBanner("protect", "pending", "Ready to test " + action, "No real account or request will be created.", "idle");
}

$("protect-action").addEventListener("change", resetProtection);

async function seedAccountFarm(action, simulated) {
  const payload = simulated.mutate(await collectDeviceSignals(window));
  const stamp = Date.now().toString(36);
  for (let index = 1; index <= 3; index += 1) {
    await simulated.intel.identify({ payload, request: simulated.request(), action, linkedId: `farm-${stamp}-${index}@example.com` });
  }
}

$("protect-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  const submit = $("protect-submit");
  const action = $("protect-action").value;
  const email = $("protect-email").value.trim() || "ada@example.com";
  const controls = Array.from(submit.form.elements);
  controls.forEach((control) => (control.disabled = true));
  $("protect-timeline").replaceChildren();
  setBanner("protect", "pending", "Checking…", "Identifying the device and asking the server", "working");

  try {
    const simulated = protectScenario === "you" ? null : await simulation(protectScenario);
    if (protectScenario === "farm") {
      await seedAccountFarm(action, simulated);
      addStep("warn", "Earlier today: 3 signups from this device", "Simulated: farm-…-1, -2, -3 @example.com");
    }
    let identified = null;
    let challenge = null;
    const startedAt = performance.now();
    const result = await protect(window, {
      endpoint: DEMO_ENDPOINT,
      action,
      linkedId: email,
      fetch: demoFetch(protectScenario, (step) => {
        if (step.type === "identify") {
          identified = step.result;
          challenge = step.result.challenge;
          addStep("good", simulated ? "Simulated device profile" : "Device signals collected in the browser", simulated ? "Isolated history · 18 sample components + smart signals" : `${Math.round(step.durationMs)} ms · 18 components + smart signals`);
          const tone = step.result.decision === "allow" ? "good" : step.result.decision === "challenge" ? "warn" : "bad";
          const reasons = step.result.reasons.length ? step.result.reasons.join(" · ") : "nothing suspicious";
          addStep(tone, `Server decision for "${action}": ${step.result.decision}`, `Suspect score ${step.result.event.smartSignals.suspectScore}/100 · ${reasons}`);
        }
        if (step.type === "verify") {
          addStep(step.verified.valid ? "good" : "bad", step.verified.valid ? "Server verified the proof-of-work" : "Server rejected the proof-of-work", step.verified.valid ? "Signature, expiry and work checked; challenge marked as used" : step.verified.reason);
        }
      }, simulated),
    });
    const totalMs = Math.round(performance.now() - startedAt);

    if (result.challenged) {
      addStep("good", `Invisible challenge solved in ${result.solveMs} ms`, `${challenge?.difficulty ?? "?"}-bit SHA-256 proof-of-work in the background. The visitor saw nothing.`);
    }

    if (!result.token) {
      setBanner("protect", "bad", "Blocked", identified?.reasons[0] ?? "The server refused this request", "blocked");
      return;
    }

    const { intel } = simulated ?? await loadDemoServer();
    const check = await intel.verifyToken(result.token, { action });
    addStep(check.valid ? "good" : "bad", action + " token verification", check.valid ? `valid · visitor ${check.claims.visitorId.slice(0, 10)}… · challengePassed: ${check.claims.challengePassed}` : check.reason);
    if (!check.valid) throw new Error(check.reason);
    const replay = await intel.verifyToken(result.token, { action });
    if (replay.valid || replay.reason !== "replayed") throw new Error("Replay check failed");
    addStep("good", "Replaying the same token is refused", `reason: ${replay.reason} (tokens are single-use and expire after 5 minutes)`);

    setBanner(
      "protect", "ok",
      action + (result.challenged ? " allowed after a challenge" : " allowed"),
      `${totalMs} ms end to end · no CAPTCHA shown`,
      result.challenged ? "challenged" : "allowed",
    );
  } catch (error) {
    setBanner("protect", "bad", "Something went wrong", error.message, "error");
  } finally {
    controls.forEach((control) => (control.disabled = false));
  }
});

selectScenario("you");
