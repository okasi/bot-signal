import { fileURLToPath } from "node:url";
import { chromium, type Browser, type BrowserContext, type Page } from "playwright";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { startTestServer, type TestServer } from "../helpers/test-server.js";
import { detectServerClient } from "../../src/edge.js";
import type { InstantClientAsyncResult, InstantClientResult } from "../../src/types.js";

interface PageDetection {
  sync: InstantClientResult;
  async: InstantClientAsyncResult;
  isHuman: boolean;
  isHumanAsync: boolean;
}

// The detector runs from ordinary page scripts. Playwright only reads the
// completed result from the DOM, so its evaluate stack cannot affect detection.
const DETECTION_PAGE = `<!doctype html>
<html><head><script src="/dist/browser.global.js"></script></head><body>
<script>
void (async () => {
  try {
    const detection = {
      sync: BotSignal.detectInstantClient(window),
      async: await BotSignal.detectInstantClientAsync(window),
      isHuman: BotSignal.isHuman(window),
      isHumanAsync: await BotSignal.isHumanAsync(window),
    };
    document.documentElement.setAttribute("data-result", JSON.stringify(detection));
  } catch (error) {
    document.documentElement.setAttribute("data-result", JSON.stringify({ error: String(error) }));
  }
})();
</script></body></html>`;

async function detectInPage(browser: Browser | BrowserContext, baseUrl: string): Promise<PageDetection> {
  const page = await browser.newPage();
  try {
    await page.route("**/playwright-detection", (route) =>
      route.fulfill({ contentType: "text/html", body: DETECTION_PAGE }),
    );
    await page.goto(`${baseUrl}/playwright-detection`);
    const root = page.locator("html[data-result]");
    await root.waitFor();
    const result = JSON.parse((await root.getAttribute("data-result"))!);
    expect(result.error).toBeUndefined();
    return result;
  } finally {
    await page.close();
  }
}

async function serveDemoBundles(page: Page) {
  await page.route("**/docs/browser.js*", (route) => route.fulfill({
    path: fileURLToPath(new URL("../../dist/browser.js", import.meta.url)),
    contentType: "text/javascript",
  }));
  await page.route("**/docs/edge.js*", (route) => route.fulfill({
    path: fileURLToPath(new URL("../../dist/edge.js", import.meta.url)),
    contentType: "text/javascript",
  }));
}

describe("actual Playwright Chromium detection in page scripts", () => {
  let server: TestServer;

  beforeAll(async () => {
    server = await startTestServer();
  });

  afterAll(async () => {
    await server.close();
  });

  it.each([true, false])("detects stock Chromium with headless=%s", async (headless) => {
    const browser = await chromium.launch({ headless });
    try {
      const result = await detectInPage(browser, server.baseUrl);
      for (const verdict of [result.sync, result.async]) {
        expect(verdict.isWebDriver).toBe(true);
        expect(verdict.isLegitClient).toBe(false);
        expect(verdict.suspicionScore).toBe(1);
        expect(verdict.automation.isAutomated).toBe(true);
        expect(verdict.automation.kind).toBe("browser-automation");
        expect(verdict.automation.alternatives).toContain("playwright");
      }
      expect(result.isHuman).toBe(false);
      expect(result.isHumanAsync).toBe(false);
      console.info(JSON.stringify({
        chromium: browser.version(), headless,
        isHuman: result.isHuman, isHumanAsync: result.isHumanAsync,
        webdriver: result.sync.isWebDriver, score: result.sync.suspicionScore,
        automation: result.sync.automation,
      }));
    } finally {
      await browser.close();
    }
  });

  it("attributes an actual Playwright exposed binding", async () => {
    const browser = await chromium.launch({ headless: true });
    const context = await browser.newContext();
    try {
      await context.exposeBinding("testBinding", () => "ready");
      const result = await detectInPage(context, server.baseUrl);
      for (const verdict of [result.sync, result.async]) {
        expect(verdict.isPlaywright).toBe(true);
        expect(verdict.isLegitClient).toBe(false);
        expect(verdict.automation.kind).toBe("playwright");
      }
      expect(result.isHuman).toBe(false);
      expect(result.isHumanAsync).toBe(false);
    } finally {
      await context.close();
      await browser.close();
    }
  });

  it("solves the puzzle in a worker and falls back when the CSP blocks it", async () => {
    const browser = await chromium.launch({ headless: true });
    try {
      for (const [bundle, blocked] of [["browser.global.js", false], ["challenge.js", false], ["challenge.js", true]] as const) {
        const page = await browser.newPage();
        await page.route("**/solver", (route) => route.fulfill({
          contentType: "text/html",
          headers: blocked ? { "content-security-policy": "worker-src 'none'" } : {},
          body: `<!doctype html>${bundle === "browser.global.js" ? '<script src="/dist/browser.global.js"></script>' : ""}
<script type="module">
${bundle === "browser.global.js" ? "const { solveChallenge } = BotSignal;" : 'import { solveChallenge } from "/dist/challenge.js";'}
let answers = 0;
const NativeWorker = Worker;
window.Worker = class extends NativeWorker {
  constructor(url) { super(url); this.addEventListener("message", () => { answers += 1; }); }
};
const challenge = { algorithm: "sha256-leading-zero-bits", salt: "browser", difficulty: 14 };
const main = await solveChallenge(challenge, { worker: false });
const solved = await solveChallenge(challenge);
document.documentElement.dataset.result = JSON.stringify({ same: main.nonce === solved.nonce, answers });
</script>`,
        }));
        await page.goto(`${server.baseUrl}/solver`);
        const root = page.locator("html[data-result]");
        await root.waitFor({ state: "attached" });
        expect(JSON.parse((await root.getAttribute("data-result"))!), `${bundle} blocked=${blocked}`)
          .toEqual({ same: true, answers: blocked ? 0 : 1 });
        await page.close();
      }
    } finally {
      await browser.close();
    }
  });

  it("computes the same frontend ID across independent browser histories", async () => {
    const browser = await chromium.launch();
    try {
      const first = await browser.newPage({ userAgent: "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 Chrome/145.0.0.0 Safari/537.36" });
      const second = await browser.newPage({
        userAgent: "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 Chrome/145.0.0.0 Safari/537.36 OPR/130",
        viewport: { width: 800, height: 600 },
        screen: { width: 1280, height: 720 },
      });
      const ids = [];
      for (const page of [first, second]) {
        await serveDemoBundles(page);
        await page.goto(`${server.baseUrl}/docs/index.html#cross-browser`);
        await page.locator("#device-log li").first().waitFor();
        ids.push(JSON.parse(await page.locator("#device-json").innerText()));
      }
      expect(ids[0].deviceId).toMatch(/^fp1_[a-f0-9]{24}$/);
      expect(ids[1].deviceId).toBe(ids[0].deviceId);
      expect(ids[1].visitorId).not.toBe(ids[0].visitorId);
      await second.reload();
      await second.locator("#device-log li").first().waitFor();
      expect(await second.locator("#device-id").textContent()).toBe(ids[0].deviceId);
    } finally {
      await browser.close();
    }
  });

  it("normalizes different iOS screen reports and desktop mode", async () => {
    const browser = await chromium.launch();
    try {
      const mobile = "Mozilla/5.0 (iPhone; CPU iPhone OS 18_7 like Mac OS X) AppleWebKit/605.1.15";
      const profiles = [
        [mobile + " Version/26.5 Mobile/15E148 Safari/604.1", 414, 896],
        [mobile + " Version/26.5 Mobile/15E148 Safari/604.1", 393, 852],
        [mobile + " CriOS/145.0.0.0 Mobile/15E148 Safari/604.1", 402, 824],
        ["Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 CriOS/145 Version/26.5 Safari/605.1.15", 402, 874],
      ] as const;
      const ids = new Set();
      for (const [userAgent, width, height] of profiles) {
        const page = await browser.newPage({
          userAgent, isMobile: true, hasTouch: true, timezoneId: "Europe/Stockholm",
          viewport: { width: 402, height: 760 }, screen: { width, height },
        });
        await serveDemoBundles(page);
        await page.goto(`${server.baseUrl}/docs/index.html#cross-browser`);
        await page.locator("#device-log li").first().waitFor();
        await page.getByText("Compare fingerprint inputs").click();
        expect(JSON.parse(await page.locator("#device-inputs").innerText())).toEqual({
          origin: server.baseUrl, os: "ios", shortSideRange: "384-415", timezone: "Europe/Stockholm",
          regional: { formats: { date: expect.any(String), numbers: expect.any(String) }, languages: expect.any(String), intl: expect.any(String), hour12: expect.any(Boolean) },
        });
        ids.add(await page.locator("#device-id").textContent());
        await page.close();
      }
      expect(ids.size).toBe(1);
    } finally {
      await browser.close();
    }
  });

  it("shows automation in the demo and copies the actual detection details", async () => {
    const browser = await chromium.launch({ headless: true });
    const context = await browser.newContext({ permissions: ["clipboard-read", "clipboard-write"] });
    try {
      const page = await context.newPage();
      await serveDemoBundles(page);
      const errors: string[] = [];
      page.on("pageerror", error => errors.push(error.message));
      await page.goto(`${server.baseUrl}/docs/index.html`);
      await page.locator("#instant-banner.banner--bad").waitFor();
      expect(await page.locator("#hero-verdict-text").textContent()).toBe("Automation suspected");
      await page.getByRole("button", { name: "Copy detection details" }).click();
      // Wait for this page's diagnostics, not the short-lived "Copied" animation.
      const copied = await page.waitForFunction(async () => {
        const text = await navigator.clipboard.readText();
        return text.includes(JSON.stringify(location.href)) ? text : null;
      });
      const details = JSON.parse(await copied.jsonValue());
      expect(details.version).toBeTruthy();
      expect(details.navigator.webdriver).toBe(true);
      expect(details.result.isLegitClient).toBe(false);
      expect(details.result.automation.isAutomated).toBe(true);
      expect(details.result.automation.alternatives).toContain("playwright");

      // The device ID demo runs the real engine in the tab and survives a wipe.
      await page.locator("#device-log li").first().waitFor();
      const firstId = await page.locator("#device-visitor-id").textContent();
      expect(firstId).toMatch(/^[A-Za-z0-9_-]{16,}$/);
      const deviceId = await page.locator("#device-id").textContent();
      expect(deviceId).toMatch(/^[A-Za-z0-9_-]{16,}$/);
      await page.locator("#fingerprint-signals li").first().waitFor({ state: "attached" });
      expect(await page.locator("#device-fingerprint").count()).toBe(0);
      expect(deviceId).toMatch(/^fp1_[0-9a-f]{24}$/);
      expect(await page.locator("#fingerprint-signals li").count()).toBe(20);
      expect(await page.locator("#fingerprint-signals").textContent()).toContain("WebGPU limits");
      expect(await page.locator("#fingerprint-signals").textContent()).toContain("Audio filter");
      const comparison = page.locator("#comparison-rows code");
      await comparison.first().waitFor();
      const logos = page.locator("#comparison-rows img");
      expect(await logos.evaluateAll(async (images) => Promise.all(images.map(async (image) => {
        await (image as HTMLImageElement).decode();
        return image.getAttribute("src");
      })))).toEqual(["./chrome.svg", "./safari.png"]);
      const [chromeVisitor, chromeDevice, initial, safariVisitor, safariDevice, score] = await comparison.allTextContents();
      expect(chromeVisitor).not.toBe(safariVisitor);
      expect(chromeDevice).toBe(safariDevice);
      expect([initial, score]).toEqual(["0%", "60%"]);
      const stage = page.locator("#comparison-stage");
      await page.locator('#comparison-mode [value="weak"]').click();
      await page.locator('#comparison-stage[data-match="weak"]').waitFor();
      expect((await comparison.allTextContents()).slice(4)).toEqual([chromeDevice, "20%"]);
      const network = page.locator('#comparison-inputs [value="network"]');
      await network.press("Space");
      await page.locator('#comparison-stage[data-match="none"]').waitFor();
      expect(await network.getAttribute("aria-pressed")).toBe("false");
      await page.emulateMedia({ reducedMotion: "reduce" });
      await page.locator('#comparison-mode [value="same"]').click();
      await page.locator('#comparison-stage[data-match="shared"]').waitFor();
      expect(await stage.evaluate((element) => element.getAnimations({ subtree: true }).length)).toBe(0);
      await page.locator('#comparison-mode [value="different"]').click();
      await page.locator('#comparison-stage[data-match="none"]').waitFor();
      await page.emulateMedia({ reducedMotion: "no-preference" });
      expect(await comparison.nth(4).textContent()).not.toBe(chromeDevice);
      expect(await comparison.last().textContent()).toBe("0%");
      expect(await page.locator("#device-log li").count()).toBe(1);
      await page.getByRole("button", { name: "Wipe cookie & token, re-identify" }).click();
      await page.locator("#device-log li").nth(1).waitFor();
      expect(await page.locator("#device-visitor-id").textContent()).toBe(firstId);
      expect(await page.locator("#device-id").textContent()).toBe(deviceId);
      await page.locator("#fingerprint-summary").filter({ hasText: "similarity" }).waitFor();
      await page.locator("#device-forget").click();
      await page.locator("#device-log li").nth(2).waitFor();
      expect(await page.locator("#device-visitor-id").textContent()).not.toBe(firstId);
      expect(await page.locator("#device-id").textContent()).toBe(deviceId);

      for (const preset of ["curl-aws", "stealth-vpn", "relay", "clean"]) {
        await page.selectOption("#preset-select", preset);
        const shown = JSON.parse(await page.locator("#server-json").innerText());
        const expected = detectServerClient(shown.context);
        expect(shown.suspicionScore).toBeCloseTo(expected.suspicionScore);
        expect(shown.isLegitClient).toBe(expected.isLegitClient);
        expect(shown.signals.map((s: { id: string }) => s.id))
          .toEqual(expected.signals.filter(s => s.triggered).map(s => s.id));
      }
      await page.locator("#toggle-crawler-identity-spoofed button").click();
      expect(await page.locator("#preset-select").inputValue()).toBe("custom");
      expect(await page.locator("#server-score-value").innerText()).toBe("0.950");
      await page.locator('[data-filter="flagged"]').click();

      for (const [action, scenario, outcome] of [
        ["signup", "farm", "challenged"],
        ["signup", "clean", "allowed"],
        ["signup", "grey", "challenged"],
        ["content", "grey", "allowed"],
        ["api", "bot", "blocked"],
        ["checkout", "clean", "allowed"],
        ["login", "clean", "allowed"],
      ] as const) {
        await page.selectOption("#protect-action", action);
        await page.locator(`[data-scenario="${scenario}"]`).click();
        expect(await page.locator("#protect-code").textContent()).toContain(JSON.stringify(action));
        await page.locator("#protect-submit").click();
        await page.locator("#protect-submit:enabled").waitFor();
        const timeline = await page.locator("#protect-timeline").innerText();
        expect(await page.locator("#protect-banner-pill").textContent(), `${action}/${scenario}: ${timeline}`).toBe(outcome);
        if (outcome !== "blocked") expect(timeline).toContain("reason: replayed");
        if (outcome === "challenged") expect(timeline).toContain("Server verified the proof-of-work");
      }
      expect(await page.locator('[data-filter="flagged"]').getAttribute("class")).toContain("chip--on");
      expect(errors).toEqual([]);
    } finally {
      await context.close();
      await browser.close();
    }
  });
});
