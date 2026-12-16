export const $ = (id) => document.getElementById(id);

/* ================================ theme ================================= */

const themeToggle = $("theme-toggle");

function currentTheme() {
  const set = document.documentElement.dataset.theme;
  if (set === "light" || set === "dark") return set;
  return matchMedia("(prefers-color-scheme: dark)").matches ? "dark" : "light";
}

themeToggle.addEventListener("click", () => {
  const next = currentTheme() === "dark" ? "light" : "dark";
  document.documentElement.dataset.theme = next;
  localStorage.setItem("dbc-theme", next);
});

/* ============================ copy buttons ============================== */

export async function copyText(text, button) {
  try {
    await navigator.clipboard.writeText(text);
    button.classList.add("is-copied");
    const swapLabel = button.classList.contains("copy-mini");
    if (swapLabel && button.dataset.label === undefined) {
      button.dataset.label = button.textContent;
      button.textContent = "Copied";
    }
    setTimeout(() => {
      button.classList.remove("is-copied");
      if (swapLabel && button.dataset.label !== undefined) {
        button.textContent = button.dataset.label;
        delete button.dataset.label;
      }
    }, 1400);
  } catch {
    /* clipboard unavailable — ignore */
  }
}

$("copy-install").addEventListener("click", (event) => {
  copyText($("install-cmd").textContent.trim(), event.currentTarget);
});

for (const button of document.querySelectorAll("[data-copy-target]")) {
  button.addEventListener("click", () => {
    copyText($(button.dataset.copyTarget).innerText, button);
  });
}

export function setBanner(prefix, tone, title, detail, label) {
  const banner = $(`${prefix}-banner`);
  banner.classList.remove("banner--ok", "banner--bad", "banner--pending");
  banner.classList.add(`banner--${tone}`);
  $(`${prefix}-banner-title`).textContent = title;
  $(`${prefix}-banner-detail`).textContent = detail;
  const pill = $(`${prefix}-banner-pill`);
  pill.className = `pill pill--${tone}`;
  pill.textContent = label ?? (tone === "ok" ? "legit" : tone === "bad" ? "suspicious" : "pending");
}

function meterTone(score, threshold) {
  if (score >= threshold) return "bad";
  if (score >= threshold * 0.6) return "warn";
  return "good";
}

export function paintMeter(fillId, valueId, score, threshold) {
  const fill = $(fillId);
  fill.style.width = `${Math.min(score * 100, 100)}%`;
  fill.classList.remove("meter__fill--warn", "meter__fill--bad");
  const tone = meterTone(score, threshold);
  if (tone !== "good") fill.classList.add(`meter__fill--${tone}`);
  $(valueId).textContent = score.toFixed(3);
}
