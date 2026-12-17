import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import type { Browser, BrowserContext, Page } from "patchright";

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "../..");
const BROWSER_BUNDLE_PATH = path.join(ROOT, "dist/browser.js");

let cachedBrowserBundle: string | null = null;

function readBrowserBundle(): string {
  if (!cachedBrowserBundle) {
    cachedBrowserBundle = fs.readFileSync(BROWSER_BUNDLE_PATH, "utf-8");
  }
  return cachedBrowserBundle;
}

export const INSTANT_RESULT_KEYS = [
  "isWebDriver",
  "isPhantomJS",
  "isNightmare",
  "isSelenium",
  "isDomAutomation",
  "isHeadless",
  "isSuspiciousResolution",
  "isUserAgentValid",
  "isWebGLSupported",
  "isModern",
  "isMissingChromeObject",
  "isSoftwareRenderer",
  "isSuspiciousWindowDimensions",
  "isEmptyPlugins",
  "isAutomationArtifacts",
  "isPlaywright",
  "isPuppeteer",
  "isChromeDriver",
  "isSuspiciousWebDriverDescriptor",
  "isUserAgentDataMismatch",
  "isLanguageInconsistent",
  "isPluginMimeTypeInconsistent",
  "isNativeFunctionTampered",
  "isNavigatorIdentityInconsistent",
  "isPluginArrayInconsistent",
  "isIframeInconsistent",
  "isErrorStackAutomation",
  "isDefaultAutomationViewport",
  "isSuspiciousHardware",
  "isZeroConnectionRtt",
  "isCanvasTampered",
  "hasSparseCanvasNoise",
  "isEngineInconsistent",
  "isGpuPlatformMismatch",
  "isMediaQueryInconsistent",
  "isScreenGeometryInconsistent",
  "isMissingProprietaryCodecs",
  "isCanvasNoiseInjected",
  "isTimezoneInconsistent",
  "isMissingGreaseBrand",
  "isChromium",
  "isLegitClient",
] as const;

interface InstantSignalSummary {
  id: string;
  triggered: boolean;
  weight: number;
}

export type InstantBrowserResult = Record<
  (typeof INSTANT_RESULT_KEYS)[number],
  boolean
> & {
  suspicionScore: number;
  confidence: "high" | "medium" | "low";
  signals: InstantSignalSummary[];
  automation: {
    isAutomated: boolean;
    kind: string;
    confidence: "high" | "medium" | "low";
    evidence: string[];
    alternatives: string[];
  };
};

export interface PatchrightSession {
  browser: Browser;
  context: BrowserContext;
  page: Page;
}

/**
 * Patchright evaluates scripts in an isolated execution context (not the page's
 * main world). Load the browser bundle there so page.evaluate can call detection APIs.
 */
async function injectDetectionBundle(page: Page): Promise<void> {
  const bundle = readBrowserBundle();
  const injected = await page.evaluate((code) => {
    const blob = new Blob([code], { type: "text/javascript" });
    const url = URL.createObjectURL(blob);
    const dynamicImport = new Function("specifier", "return import(specifier)") as (
      specifier: string,
    ) => Promise<Record<string, unknown>>;

    return dynamicImport(url)
      .then((detection) => {
        URL.revokeObjectURL(url);
        window.__detection = detection as HarnessWindow["__detection"];
        window.__harnessReady = true;
        const status = document.getElementById("status");
        if (status) {
          status.textContent = "ready";
        }
        return true;
      })
      .catch((error: unknown) => {
        URL.revokeObjectURL(url);
        throw error;
      });
  }, bundle);

  if (!injected) {
    throw new Error("Failed to inject detection bundle into patchright page");
  }
}

export async function navigateToHarness(page: Page, baseUrl: string): Promise<void> {
  await page.goto(`${baseUrl}/harness`, { waitUntil: "networkidle" });
  await injectDetectionBundle(page);
}

export async function openHarnessPage(
  browser: Browser,
  baseUrl: string,
): Promise<PatchrightSession> {
  const context = await browser.newContext({
    viewport: { width: 1280, height: 800 },
    locale: "en-US",
  });
  const page = await context.newPage();
  await navigateToHarness(page, baseUrl);

  return { browser, context, page };
}

export async function runInstantDetection(
  page: Page,
  options: { scoreThreshold?: number } = {},
): Promise<InstantBrowserResult> {
  return page.evaluate((opts) => {
    const detection = window.__detection;
    return detection.detectInstantClient(window, opts);
  }, options);
}

export async function runInstantDetectionAsync(
  page: Page,
): Promise<
  InstantBrowserResult & {
    isShaderF16Supported: boolean | null;
    isCdpDetected: boolean | null;
    isNotificationPermissionInconsistent: boolean | null;
    isHighEntropyUserAgentDataMismatch: boolean | null;
    isWorkerInconsistent: boolean | null;
    isWebDriverInWorker: boolean | null;
    isWorkerWebGLInconsistent: boolean | null;
    isCdpDetectedInWorker: boolean | null;
  }
> {
  return page.evaluate(async () => {
    const detection = window.__detection;
    return detection.detectInstantClientAsync(window);
  });
}

/**
 * Loads the IIFE as a normal page script and runs detection in the page-owned
 * main world. The result crosses the Patchright realm boundary through a DOM
 * attribute so the test does not evaluate the detector from automation code.
 */
export async function runMainWorldInstantDetectionAsync(
  page: Page,
): Promise<
  InstantBrowserResult & {
    isShaderF16Supported: boolean | null;
    isCdpDetected: boolean | null;
    isNotificationPermissionInconsistent: boolean | null;
    isHighEntropyUserAgentDataMismatch: boolean | null;
    isWorkerInconsistent: boolean | null;
    isWebDriverInWorker: boolean | null;
    isWorkerWebGLInconsistent: boolean | null;
    isCdpDetectedInWorker: boolean | null;
  }
> {
  const resultAttribute = "data-main-world-detection-result";

  await page.evaluate(
    async ({ attribute }) => {
      document.documentElement.removeAttribute(attribute);

      let bundle = document.querySelector<HTMLScriptElement>(
        "script[data-detection-main-world]",
      );
      if (!bundle) {
        bundle = document.createElement("script");
        bundle.src = "/dist/browser.global.js";
        bundle.dataset.detectionMainWorld = "true";
        await new Promise<void>((resolve, reject) => {
          bundle?.addEventListener("load", () => resolve(), { once: true });
          bundle?.addEventListener(
            "error",
            () => reject(new Error("bundle load failed")),
            { once: true },
          );
          document.head.append(bundle as HTMLScriptElement);
        });
      }

      const runner = document.createElement("script");
      runner.textContent = `void (async () => {
        try {
          const result = await window.BotSignal.detectInstantClientAsync(window);
          document.documentElement.setAttribute(${JSON.stringify(attribute)}, JSON.stringify(result));
        } catch (error) {
          document.documentElement.setAttribute(${JSON.stringify(attribute)}, JSON.stringify({ error: String(error) }));
        }
      })();`;
      document.head.append(runner);
      runner.remove();
    },
    { attribute: resultAttribute },
  );

  await page.waitForFunction(
    (attribute) => document.documentElement.hasAttribute(attribute),
    resultAttribute,
  );
  const serialized = await page.locator("html").getAttribute(resultAttribute);
  const result = JSON.parse(serialized ?? "null") as InstantBrowserResult & {
    isShaderF16Supported: boolean | null;
    isCdpDetected: boolean | null;
    isNotificationPermissionInconsistent: boolean | null;
    isHighEntropyUserAgentDataMismatch: boolean | null;
    isWorkerInconsistent: boolean | null;
    isWebDriverInWorker: boolean | null;
    isWorkerWebGLInconsistent: boolean | null;
    isCdpDetectedInWorker: boolean | null;
    error?: string;
  };
  if (result.error) {
    throw new Error(result.error);
  }
  return result;
}

export type BehavioralScenario =
  | "linear-mouse"
  | "teleport-mouse"
  | "linear-scroll"
  | "linear-typing"
  | "click-without-mouse"
  | "synthetic-click"
  | "robotic-combo"
  | "organic-combo";

export async function runBehavioralScenario(
  page: Page,
  scenario: BehavioralScenario,
  observeMs: number,
  scoreThreshold = 0.55,
): Promise<{
  suspicionScore: number;
  isLegitClient: boolean;
  signals: Array<{ id: string; triggered: boolean }>;
  sampleCounts?: {
    mouseMoves: number;
    scrolls: number;
    keyPresses: number;
    clicks: number;
  };
  observationMs?: number;
}> {
  return page.evaluate(
    ({ activeScenario, durationMs, threshold }) => {
      const detection = window.__detection;
      const detector = detection.createBehavioralClientDetector({
        context: window,
        scoreThreshold: threshold,
      });

      // Synthetic events are synchronous. Keep their timestamps independent
      // of scheduler jitter in the isolated browser context.
      let now = Date.now();
      const advance = (ms: number) => { now += ms; };

      const dispatchMouseMove = (x: number, y: number) => {
        window.dispatchEvent(
          new MouseEvent("mousemove", { clientX: x, clientY: y, bubbles: true }),
        );
      };

      const dispatchWheel = (deltaY: number) => {
        window.dispatchEvent(new WheelEvent("wheel", { deltaY, bubbles: true }));
      };

      const dispatchKeyDown = () => {
        window.dispatchEvent(new KeyboardEvent("keydown", { bubbles: true }));
      };

      const dispatchClick = (x: number, y: number) => {
        const target = document.getElementById("click-target") ?? window;
        target.dispatchEvent(
          new MouseEvent("click", { clientX: x, clientY: y, bubbles: true }),
        );
      };

      const originalNow = Date.now;
      Date.now = () => now;
      try {
        detector.start();
        switch (activeScenario) {
          case "linear-mouse":
          case "linear-scroll":
          case "linear-typing":
          case "robotic-combo": {
            const combo = activeScenario === "robotic-combo";
            if (combo || activeScenario === "linear-mouse") {
              for (let step = 1; step <= 12; step += 1) {
                dispatchMouseMove(step * 40, step * 20);
                advance(16);
              }
            }
            if (combo || activeScenario === "linear-scroll") {
              for (let step = 0; step < 6; step += 1) {
                dispatchWheel(120);
                advance(100);
              }
            }
            if (combo || activeScenario === "linear-typing") {
              for (const _char of "automated-input") {
                dispatchKeyDown();
                advance(50);
              }
            }
            if (combo) dispatchClick(120, 80);
            break;
          }
          case "teleport-mouse":
            dispatchMouseMove(10, 10);
            advance(5);
            dispatchMouseMove(900, 500);
            break;
          case "click-without-mouse":
          case "synthetic-click":
            dispatchClick(120, 80);
            break;
          case "organic-combo": {
            const mousePoints = [
              [12, 8, 64], [34, 19, 127], [61, 41, 79], [95, 58, 106],
              [130, 71, 68], [178, 89, 134], [220, 96, 95],
            ] as const;
            for (const [x, y, delay] of mousePoints) {
              dispatchMouseMove(x, y);
              advance(delay);
            }
            for (const [delta, delay] of [[120, 161], [84, 214], [210, 126], [36, 235], [160, 176], [52, 141]]) {
              dispatchWheel(delta);
              advance(delay);
            }
            for (const delay of [110, 178, 84, 146, 192, 101, 156, 95, 185, 115, 139]) {
              dispatchKeyDown();
              advance(delay);
            }
            break;
          }
          default: {
            const neverScenario: never = activeScenario;
            throw new Error(`Unknown scenario: ${neverScenario}`);
          }
        }
        advance(durationMs);
        detector.stop();
      } finally {
        Date.now = originalNow;
      }
      const result = detector.getResult();

      return {
        suspicionScore: result.suspicionScore,
        isLegitClient: result.isLegitClient,
        signals: result.signals.map((signal) => ({
          id: signal.id,
          triggered: signal.triggered,
        })),
        sampleCounts: result.sampleCounts,
        observationMs: result.observationMs,
      };
    },
    { activeScenario: scenario, durationMs: observeMs, threshold: scoreThreshold },
  );
}

export function triggeredSignalIds(
  signals: Array<{ id: string; triggered: boolean }>,
): string[] {
  return signals.filter((signal) => signal.triggered).map((signal) => signal.id);
}

interface HarnessWindow extends Window {
  __harnessReady?: boolean;
  __detection: {
    isHuman: (window: any, opts?: any) => boolean;
    isHumanAsync: (window: any, opts?: any) => Promise<boolean>;
    detectInstantClient: (
      context: Window,
      options?: { scoreThreshold?: number },
    ) => InstantBrowserResult;
    detectInstantClientAsync: (
      context: Window,
    ) => Promise<
      InstantBrowserResult & {
        isShaderF16Supported: boolean | null;
        isCdpDetected: boolean | null;
        isNotificationPermissionInconsistent: boolean | null;
        isHighEntropyUserAgentDataMismatch: boolean | null;
        isWorkerInconsistent: boolean | null;
        isWebDriverInWorker: boolean | null;
        isWorkerWebGLInconsistent: boolean | null;
        isCdpDetectedInWorker: boolean | null;
      }
    >;
    createBehavioralClientDetector: (options: {
      context: Window;
      scoreThreshold?: number;
    }) => {
      observe: (ms: number) => Promise<{
        suspicionScore: number;
        isLegitClient: boolean;
        signals: Array<{ id: string; triggered: boolean }>;
      }>;
    };
  };
}

declare global {
  interface Window {
    __harnessReady?: boolean;
    __detection: HarnessWindow["__detection"];
  }
}
