import type { ExtendedWindow } from "./types.js";
import { isChromiumBrowser } from "./webgpu.js";

const SOFTWARE_RENDERER_PATTERNS = [
  /swiftshader/i,
  /llvmpipe/i,
  /mesa offscreen/i,
  /software renderer/i,
];

/**
 * GPU strings that only exist on one platform. A renderer that names a
 * graphics backend the claimed OS cannot run is a spoofed WebGL identity.
 */
const GPU_PLATFORM_RULES: Array<{ renderer: RegExp; platform: RegExp }> = [
  { renderer: /Direct3D|\bD3D(?:9|11|12)\b/i, platform: /Windows|Win64|WOW64/i },
  {
    renderer: /Metal Renderer|Apple GPU|Apple M\d/i,
    platform: /Macintosh|Mac OS X|iPhone|iPad|iPod/i,
  },
];

/** `navigator.deviceMemory` is quantised to powers of two by every engine. */
const ALLOWED_DEVICE_MEMORY = [0.25, 0.5, 1, 2, 4, 8, 16, 32, 64];

/**
 * How far a canvas channel may drift before it counts as rewritten. Colour
 * management on wide-gamut displays moves values by a step, and the per-origin
 * noise that browser fingerprint protection injects — Opera, Brave, and
 * privacy extensions all do it, intermittently — perturbs the low bits. Neither
 * belongs to a bot, so the band is wide enough to clear both while a stubbed or
 * constant-returning canvas still lands far outside it.
 */
const CANVAS_CHANNEL_TOLERANCE = 8;

/** Colour depths real display pipelines report; anything else is fabricated. */
const ALLOWED_COLOR_DEPTHS = [8, 15, 16, 24, 30, 32, 48];

/**
 * Chromium appends a GREASE brand — a deliberately varied nonsense entry such
 * as `"Not/A)Brand"` — to every `userAgentData.brands` list so that servers
 * cannot hardcode the set. The punctuation between the words is arbitrary by
 * design, so match the words rather than any one spelling.
 */
const GREASE_BRAND_PATTERN = /not[^a-z0-9]*a[^a-z0-9]*brand/i;

/** Navigator properties every engine exposes as prototype accessors. */
const NAVIGATOR_ACCESSOR_PROPERTIES = [
  "webdriver",
  "hardwareConcurrency",
  "languages",
  "plugins",
] as const;

const PLAYWRIGHT_KEY_PATTERNS = [
  /^__playwright(?:__binding__)?$/,
  /^__pw(?:InitScripts|_manual)$/,
];

const PUPPETEER_KEY_PATTERNS = [
  /^__puppeteer_evaluation_script__$/,
];

const CHROMEDRIVER_KEY_PATTERNS = [
  /^cdc_[a-zA-Z0-9]{10,}_(?:Array|JSON|Object|Promise|Proxy|Symbol|Window)$/,
  /^\$cdc_[a-zA-Z0-9]{10,}_$/,
  /^\$chrome_asyncScriptInfo$/,
  /^_WEBDRIVER_ELEM_CACHE$/,
];

const LEGACY_AUTOMATION_KEY_PATTERNS = [
  /^_Selenium_IDE_Recorder$/,
  /^_selenium$/,
  /^calledSelenium$/,
  /^webdriver$/,
  /^__webdriverFunc$/,
  /^__lastWatir(?:Alert|Confirm|Prompt)$/,
  /^ChromeDriverw$/,
  /^awesomium$/,
  /^RunPerfTest$/,
  /^CefSharp$/,
  /^fmget_targets$/,
  /^geb$/,
  /^nightmare$/,
  /^__phantomas$/,
  /^wdioElectron$/,
];

const LEGACY_DOCUMENT_KEY_PATTERNS = [
  /^driver-evaluate$/,
  /^webdriver-evaluate$/,
  /^webdriverCommand$/,
  /^webdriver-evaluate-response$/,
  /^webdriver$/,
  /^_Selenium_IDE_Recorder$/,
  /^_selenium$/,
  /^calledSelenium$/,
  /^__webdriverFunc$/,
  /^__lastWatir(?:Alert|Confirm|Prompt)$/,
  /^ChromeDriverw$/,
  /^__selenium_evaluate$/,
  /^selenium-evaluate$/,
  /^__selenium_unwrapped$/,
  /^__webdriver_script_(?:fn|func|function)$/,
  /^__driver_evaluate$/,
  /^__webdriver_evaluate$/,
  /^__fxdriver_evaluate$/,
  /^__driver_unwrapped$/,
  /^__webdriver_unwrapped$/,
  /^__fxdriver_unwrapped$/,
  /^__\$webdriverAsyncExecutor$/,
];

const AUTOMATION_STACK_PATTERN = /(?:pptr:|UtilityScript\.)/i;
const PLAYWRIGHT_BINDING_SOURCE_PATTERN =
  /exposeBindingHandle supports a single argument/;
const PUPPETEER_BINDING_SOURCE_PATTERN = /This is the Puppeteer binding/;
const SANNYSOFT_DOCUMENT_CACHE_KEY_PATTERN = /\$[a-z]dc_/;

/** Reads a potentially page-defined property without letting its getter abort detection. */
export function getPropertySafely(
  target: object,
  property: PropertyKey,
): unknown {
  try {
    return Reflect.get(target, property);
  } catch {
    return undefined;
  }
}

function hasAutomationDocumentAttribute(context: ExtendedWindow): boolean {
  try {
    const root = context.document.documentElement;
    return Boolean(
      root?.hasAttribute &&
        ["selenium", "webdriver", "driver"].some((attribute) =>
          root.hasAttribute(attribute),
        ),
    );
  } catch {
    return false;
  }
}

function hasSannysoftDocumentCache(context: ExtendedWindow): boolean {
  for (const key in context.document) {
    if (!SANNYSOFT_DOCUMENT_CACHE_KEY_PATTERN.test(key)) {
      continue;
    }
    const value = getPropertySafely(context.document, key);
    if (
      ((typeof value === "object" && value !== null) ||
        typeof value === "function") &&
      Boolean(getPropertySafely(value, "cache_"))
    ) {
      return true;
    }
  }

  return false;
}

/** Chromium UA without the browser-provided `window.chrome` object */
export function isMissingChromeObject(context: ExtendedWindow): boolean {
  if (!isChromiumBrowser(context)) {
    return false;
  }

  // `chrome.runtime` is an extension API and is not guaranteed to be exposed
  // to ordinary web pages. Only the absence of the browser marker itself is
  // suspicious; requiring `runtime` makes legitimate Chromium look automated.
  return getPropertySafely(context, "chrome") === undefined;
}

/** Reads the unmasked WebGL vendor/renderer pair, or `null` when unavailable. */
export function readWebGlIdentity(
  context: ExtendedWindow,
): { vendor: string; renderer: string } | null {
  try {
    const canvas = context.document.createElement("canvas");
    const gl =
      canvas.getContext("webgl") ??
      canvas.getContext("experimental-webgl" as "webgl");

    if (!gl) {
      return null;
    }

    const debugInfo = gl.getExtension("WEBGL_debug_renderer_info");
    if (!debugInfo) {
      return null;
    }

    const renderer = gl.getParameter(debugInfo.UNMASKED_RENDERER_WEBGL);
    if (typeof renderer !== "string") {
      return null;
    }

    const vendor = gl.getParameter(debugInfo.UNMASKED_VENDOR_WEBGL);
    return { vendor: typeof vendor === "string" ? vendor : "", renderer };
  } catch {
    return null;
  }
}

function matchesAny(value: string, patterns: RegExp[]): boolean {
  for (let i = 0; i < patterns.length; i += 1) {
    if (patterns[i].test(value)) {
      return true;
    }
  }
  return false;
}

function getFunctionToString(context: ExtendedWindow): ((this: Function) => string) | null {
  let toString: unknown;
  try {
    toString =
      context.Function?.prototype.toString ?? Function.prototype.toString;
  } catch {
    return null;
  }
  return typeof toString === "function"
    ? (toString as (this: Function) => string)
    : null;
}

function isRenamedChromeDriverDocumentCacheValue(value: unknown): boolean {
  if (
    (typeof value !== "object" || value === null) &&
    typeof value !== "function"
  ) {
    return false;
  }
  try {
    const cache = Object.getOwnPropertyDescriptor(value, "cache_");
    const prototype = Object.getPrototypeOf(value) as object | null;
    if (
      !cache ||
      !("value" in cache) ||
      cache.value === undefined ||
      !prototype
    ) {
      return false;
    }
    const actualNames = Object.getOwnPropertyNames(prototype).sort();
    return (
      actualNames.length === 3 &&
      actualNames[0] === "isNodeReachable_" &&
      actualNames[1] === "retrieveItem" &&
      actualNames[2] === "storeItem"
    );
  } catch {
    return false;
  }
}

function isLegacyEnvironmentArtifacts(context: ExtendedWindow): boolean {
  const processValue = getPropertySafely(context, "process");
  const process =
    (typeof processValue === "object" && processValue !== null) ||
    typeof processValue === "function"
      ? processValue
      : undefined;
  const versions = process
    ? getPropertySafely(process, "versions")
    : undefined;
  const hasElectronVersion =
    ((typeof versions === "object" && versions !== null) ||
      typeof versions === "function") &&
    getPropertySafely(versions, "electron") !== undefined;
  const isElectron =
    (process && getPropertySafely(process, "type") === "renderer") ||
    hasElectronVersion ||
    /(?:Electron|SlimerJS)/i.test(
      `${context.navigator.userAgent} ${context.navigator.appVersion ?? ""}`,
    );
  let isSequentum = false;
  try {
    isSequentum = /Sequentum/i.test(String(context.external ?? ""));
  } catch {
    isSequentum = false;
  }

  return isElectron || isSequentum || hasAutomationDocumentAttribute(context);
}

/** @internal */
export interface PageScanResult {
  isPlaywright: boolean;
  isPuppeteer: boolean;
  isChromeDriver: boolean;
  isSeleniumDocument: boolean;
  isLegacyAutomation: boolean;
  hasWebGl: boolean;
  webGlIdentity: { vendor: string; renderer: string } | null;
}

/**
 * Single-pass scan over `window` and `document` own properties plus a single
 * WebGL context probe, avoiding repeated global enumerations and duplicate
 * context creation inside `detectInstantClient`.
 * @internal
 */
export function scanPageOnce(context: ExtendedWindow): PageScanResult {
  let playwright = false;
  let puppeteer = false;
  let chromeDriver = false;
  let seleniumDocument = false;
  let legacyWindow = false;
  let installedExposed = false;

  const toString = getFunctionToString(context);
  const arrayCtor = getPropertySafely(context, "Array");
  const promiseCtor = getPropertySafely(context, "Promise");
  const symbolCtor = getPropertySafely(context, "Symbol");
  const checkRenamedGlobals =
    arrayCtor !== undefined &&
    promiseCtor !== undefined &&
    symbolCtor !== undefined;
  let hasArrayAlias = false;
  let hasPromiseAlias = false;
  let hasSymbolAlias = false;

  for (const key of Object.getOwnPropertyNames(context)) {
    if (!playwright && matchesAny(key, PLAYWRIGHT_KEY_PATTERNS)) {
      playwright = true;
    }
    if (!puppeteer && matchesAny(key, PUPPETEER_KEY_PATTERNS)) {
      puppeteer = true;
    }
    if (!chromeDriver && matchesAny(key, CHROMEDRIVER_KEY_PATTERNS)) {
      chromeDriver = true;
    }
    if (
      !legacyWindow &&
      matchesAny(key, LEGACY_AUTOMATION_KEY_PATTERNS) &&
      Boolean(getPropertySafely(context, key))
    ) {
      legacyWindow = true;
    }

    const descriptor = Object.getOwnPropertyDescriptor(context, key);
    if (!descriptor || !("value" in descriptor)) {
      continue;
    }
    const value: unknown = descriptor.value;

    if (checkRenamedGlobals) {
      if (key !== "Array" && value === arrayCtor) hasArrayAlias = true;
      else if (key !== "Promise" && value === promiseCtor) hasPromiseAlias = true;
      else if (key !== "Symbol" && value === symbolCtor) hasSymbolAlias = true;
    }

    if (typeof value === "function") {
      if (!puppeteer && /^puppeteer_/.test(key)) {
        puppeteer = true;
      }
      if (!installedExposed) {
        try {
          if ((value as Function & { __installed?: unknown }).__installed === true) {
            installedExposed = true;
          }
        } catch {
          // Ignore hostile getters on exposed functions.
        }
      }
      if (toString && (!playwright || !puppeteer)) {
        try {
          const source = toString.call(value);
          if (!playwright && PLAYWRIGHT_BINDING_SOURCE_PATTERN.test(source)) {
            playwright = true;
          }
          if (!puppeteer && PUPPETEER_BINDING_SOURCE_PATTERN.test(source)) {
            puppeteer = true;
          }
        } catch {
          // Ignore functions whose toString throws.
        }
      }
    }
  }

  if (checkRenamedGlobals && hasArrayAlias && hasPromiseAlias && hasSymbolAlias) {
    chromeDriver = true;
  }

  for (const key of Object.getOwnPropertyNames(context.document)) {
    if (!chromeDriver && matchesAny(key, CHROMEDRIVER_KEY_PATTERNS)) {
      chromeDriver = true;
    }
    if (
      !seleniumDocument &&
      matchesAny(key, LEGACY_DOCUMENT_KEY_PATTERNS) &&
      Boolean(getPropertySafely(context.document, key))
    ) {
      seleniumDocument = true;
    }
    if (!chromeDriver) {
      const descriptor = Object.getOwnPropertyDescriptor(context.document, key);
      if (
        descriptor &&
        "value" in descriptor &&
        isRenamedChromeDriverDocumentCacheValue(descriptor.value)
      ) {
        chromeDriver = true;
      }
    }
  }

  if (!chromeDriver && hasSannysoftDocumentCache(context)) {
    chromeDriver = true;
  }

  let hasWebGl = false;
  let webGlIdentity: { vendor: string; renderer: string } | null = null;
  try {
    const canvas = context.document.createElement("canvas");
    const webgl = canvas.getContext("webgl");
    hasWebGl = Boolean(webgl);
    const gl = webgl ?? canvas.getContext("experimental-webgl" as "webgl");
    if (gl) {
      const debugInfo = gl.getExtension("WEBGL_debug_renderer_info");
      if (debugInfo) {
        const renderer = gl.getParameter(debugInfo.UNMASKED_RENDERER_WEBGL);
        if (typeof renderer === "string") {
          const vendor = gl.getParameter(debugInfo.UNMASKED_VENDOR_WEBGL);
          webGlIdentity = {
            vendor: typeof vendor === "string" ? vendor : "",
            renderer,
          };
        }
      }
    }
  } catch {
    // Keep defaults if canvas/WebGL is blocked.
  }

  return {
    isPlaywright: playwright,
    isPuppeteer: puppeteer,
    isChromeDriver: chromeDriver,
    isSeleniumDocument: seleniumDocument,
    isLegacyAutomation:
      legacyWindow ||
      seleniumDocument ||
      installedExposed ||
      isLegacyEnvironmentArtifacts(context),
    hasWebGl,
    webGlIdentity,
  };
}

/** @internal */
export function isSoftwareRendererFromIdentity(
  identity: { vendor: string; renderer: string } | null,
): boolean {
  if (!identity) {
    return false;
  }

  return SOFTWARE_RENDERER_PATTERNS.some((pattern) =>
    pattern.test(identity.renderer),
  );
}

/** @internal */
export function isGpuPlatformMismatchFromIdentity(
  context: ExtendedWindow,
  identity: { vendor: string; renderer: string } | null,
): boolean {
  if (!identity) {
    return false;
  }

  const userAgent = context.navigator.userAgent;
  const gpu = `${identity.vendor} ${identity.renderer}`;
  // Android desktop mode can report an x86 Linux UA while retaining ARM or touch hints.
  if (/Adreno|Mali-|PowerVR Rogue/i.test(gpu) && !/Android|CrOS/i.test(userAgent)) {
    const { platform, maxTouchPoints } = context.navigator;
    const compatibleLinux =
      /\bLinux\b/i.test(userAgent) &&
      (/Linux\s+(?:arm|aarch64)/i.test(platform) ||
        (/X11;\s*Linux\s+x86_64/i.test(userAgent) && maxTouchPoints > 0));
    if (!compatibleLinux) return true;
  }
  return GPU_PLATFORM_RULES.some(
    (rule) => rule.renderer.test(gpu) && !rule.platform.test(userAgent),
  );
}

/** WebGL reports a software renderer such as SwiftShader or llvmpipe */
export function isSoftwareRenderer(context: ExtendedWindow): boolean {
  return isSoftwareRendererFromIdentity(readWebGlIdentity(context));
}

/**
 * The WebGL renderer names a graphics backend the User-Agent's platform
 * cannot provide — Direct3D off Windows, Metal off Apple.
 */
export function isGpuPlatformMismatch(context: ExtendedWindow): boolean {
  return isGpuPlatformMismatchFromIdentity(context, readWebGlIdentity(context));
}

/** Window has no browser chrome and sits at the origin — common in headless automation */
export function isSuspiciousWindowDimensions(context: ExtendedWindow): boolean {
  if (context.outerWidth === 0 && context.outerHeight === 0) {
    return true;
  }

  const noBrowserChrome =
    context.outerWidth === context.innerWidth &&
    context.outerHeight === context.innerHeight;
  const zeroScreenOffset =
    context.screenX === 0 &&
    context.screenY === 0 &&
    context.outerWidth > 800;

  return noBrowserChrome && zeroScreenOffset;
}

/** Desktop Chromium with an empty plugin list */
export function isEmptyPlugins(context: ExtendedWindow): boolean {
  if (!isChromiumBrowser(context)) {
    return false;
  }

  // Mobile Chrome exposes no plugins by design, so an empty list there is
  // normal, not suspicious — only desktop Chromium ships the fixed PDF set.
  if (/Mobi|Android/i.test(context.navigator.userAgent)) {
    return false;
  }

  return context.navigator.plugins.length === 0;
}

/** Known automation framework/runtime artifacts on `window` / `document` */
export function isAutomationArtifacts(context: ExtendedWindow): boolean {
  const scan = scanPageOnce(context);
  return (
    scan.isPlaywright ||
    scan.isPuppeteer ||
    scan.isChromeDriver ||
    scan.isLegacyAutomation
  );
}

/** Playwright bindings or init-script registries leaked into the page realm. */
export function isPlaywright(context: ExtendedWindow): boolean {
  return scanPageOnce(context).isPlaywright;
}

/** Puppeteer evaluation helpers leaked into the page realm. */
export function isPuppeteer(context: ExtendedWindow): boolean {
  return scanPageOnce(context).isPuppeteer;
}

/** ChromeDriver/Selenium `cdc_` and element-cache artifacts. */
export function isChromeDriver(context: ExtendedWindow): boolean {
  return scanPageOnce(context).isChromeDriver;
}

/** UA major version or mobile/platform claim conflicts with User-Agent Client Hints. */
export function isUserAgentDataMismatch(context: ExtendedWindow): boolean {
  const data = context.navigator.userAgentData;
  if (!data) {
    return false;
  }

  const userAgent = context.navigator.userAgent;
  const chromeMajor = userAgent.match(/(?:Chrome|Chromium)\/(\d+)/)?.[1];
  const brandMajors = data.brands
    .filter((brand) => /^(?:Chromium|Google Chrome)$/i.test(brand.brand))
    .map((brand) => brand.version.match(/^\d+/)?.[0])
    .filter((version): version is string => version !== undefined);

  if (
    chromeMajor &&
    brandMajors.length > 0 &&
    brandMajors.some((version) => version !== chromeMajor)
  ) {
    return true;
  }

  const uaIsMobile = /Mobi/i.test(userAgent);
  if (typeof data.mobile === "boolean" && data.mobile !== uaIsMobile) {
    return true;
  }

  if (data.platform) {
    if (/Android/i.test(userAgent) && !/Android/i.test(data.platform)) {
      return true;
    }
    if (/CrOS/i.test(userAgent) && !/Chrome OS/i.test(data.platform)) {
      return true;
    }
    if (
      /Linux/i.test(userAgent) &&
      !/Android|CrOS/i.test(userAgent) &&
      !/Linux/i.test(data.platform)
    ) {
      return true;
    }
    if (/Windows/i.test(userAgent) && !/Windows/i.test(data.platform)) {
      return true;
    }
    if (
      /(Macintosh|Mac OS X)/i.test(userAgent) &&
      !/macOS/i.test(data.platform)
    ) {
      return true;
    }
  }

  return false;
}

/** `navigator.language` disagrees with the first entry in `navigator.languages`. */
export function isLanguageInconsistent(context: ExtendedWindow): boolean {
  const { language, languages } = context.navigator;
  if (!languages) {
    return false;
  }
  if (languages.length === 0) {
    return true;
  }
  if (!language) {
    return false;
  }

  return languages[0]?.toLowerCase() !== language.toLowerCase();
}

/** Plugin and MIME-type arrays were patched independently and no longer agree. */
export function isPluginMimeTypeInconsistent(context: ExtendedWindow): boolean {
  if (!context.navigator.plugins || !context.navigator.mimeTypes) {
    return false;
  }

  const pluginCount = context.navigator.plugins.length;
  const mimeTypeCount = context.navigator.mimeTypes.length;
  return (pluginCount === 0) !== (mimeTypeCount === 0);
}

function findPropertyDescriptor(
  value: object,
  property: PropertyKey,
): PropertyDescriptor | undefined {
  const visited = new Set<object>();
  let depth = 0;
  for (
    let target: object | null = value;
    target !== null && depth < 32;
    target = Object.getPrototypeOf(target) as object | null
  ) {
    if (visited.has(target)) {
      return undefined;
    }
    visited.add(target);
    depth += 1;
    const descriptor = Object.getOwnPropertyDescriptor(target, property);
    if (descriptor) {
      return descriptor;
    }
  }

  return undefined;
}

function isNativeFunction(value: unknown, toString: (this: Function) => string): boolean {
  if (typeof value !== "function") {
    return false;
  }

  try {
    return /\{\s*\[native code\]\s*\}/.test(toString.call(value));
  } catch {
    return false;
  }
}

/** Core functions or Navigator getters no longer have browser-native source. */
export function isNativeFunctionTampered(context: ExtendedWindow): boolean {
  const functionConstructor = getPropertySafely(context, "Function") as
    | FunctionConstructor
    | undefined;
  if (!functionConstructor) {
    return false;
  }

  let bind: unknown;
  let toString: unknown;
  try {
    ({ bind, toString } = functionConstructor.prototype);
  } catch {
    return true;
  }
  if (typeof toString !== "function") {
    return true;
  }
  const functionToString = toString as (this: Function) => string;
  if (
    !isNativeFunction(toString, functionToString) ||
    !isNativeFunction(bind, functionToString)
  ) {
    return true;
  }

  const isNativeNavigator =
    Object.prototype.toString.call(context.navigator) === "[object Navigator]";

  for (const property of NAVIGATOR_ACCESSOR_PROPERTIES) {
    const descriptor = findPropertyDescriptor(context.navigator, property);
    if (!descriptor) {
      continue;
    }
    // Engines expose these as prototype accessors. A plain data property means
    // something re-defined it with `Object.defineProperty(..., { value })`.
    if (!descriptor.get) {
      if (isNativeNavigator) {
        return true;
      }
      continue;
    }
    if (!isNativeFunction(descriptor.get, functionToString)) {
      return true;
    }
  }

  return false;
}

function platformContradictsUserAgent(platform: string, userAgent: string): boolean {
  if (/Android/i.test(userAgent)) {
    return !/Android|Linux/i.test(platform);
  }
  if (/CrOS/i.test(userAgent)) {
    return !/CrOS|Linux/i.test(platform);
  }
  if (/Windows/i.test(userAgent)) {
    return !/Win/i.test(platform);
  }
  if (/(?:iPhone|iPad|iPod)/i.test(userAgent)) {
    return !/(?:iPhone|iPad|iPod|Mac)/i.test(platform);
  }
  if (/(?:Macintosh|Mac OS X)/i.test(userAgent)) {
    return !/Mac/i.test(platform);
  }
  if (/Linux/i.test(userAgent)) {
    return !/Linux/i.test(platform);
  }

  return false;
}

/** Legacy Navigator identity claims contradict the User-Agent or touch support. */
export function isNavigatorIdentityInconsistent(context: ExtendedWindow): boolean {
  const navigator = context.navigator;
  const userAgent = navigator.userAgent;
  const vendor = navigator.vendor;

  if (
    (/\b(?:Chrome|Chromium|Edg)\//i.test(userAgent) &&
      vendor !== undefined &&
      vendor !== "Google Inc.") ||
    (/\bFirefox\//i.test(userAgent) && Boolean(vendor)) ||
    (/\bVersion\/[^ ]+.*Safari\//i.test(userAgent) &&
      vendor !== undefined &&
      vendor !== "Apple Computer, Inc.")
  ) {
    return true;
  }

  if (navigator.platform && platformContradictsUserAgent(navigator.platform, userAgent)) {
    return true;
  }

  if (
    navigator.productSub !== undefined &&
    /\b(?:Chrome|Chromium|Edg|Version\/[^ ]+.*Safari)\//i.test(userAgent) &&
    navigator.productSub !== "20030107"
  ) {
    return true;
  }

  // `oscpu` is Gecko-only, and Gecko keeps it in step with the User-Agent.
  // Anywhere else it is a leftover from a partially rewritten identity.
  const oscpu = navigator.oscpu;
  if (typeof oscpu === "string" && oscpu) {
    if (!/\bFirefox\//i.test(userAgent)) {
      return true;
    }
    if (platformContradictsUserAgent(oscpu, userAgent)) {
      return true;
    }
  }

  return /(?:Mobi|Android|iPhone|iPad)/i.test(userAgent) &&
    navigator.maxTouchPoints !== undefined &&
    navigator.maxTouchPoints === 0;
}

/**
 * `userAgentData.brands` omits Chromium's GREASE entry.
 *
 * Every Chromium build injects one, so a list without it was assembled by hand
 * — the signature of Client Hints set through an automation override rather
 * than produced by the browser.
 */
export function isMissingGreaseBrand(context: ExtendedWindow): boolean {
  const brands = context.navigator.userAgentData?.brands;
  if (!brands || brands.length === 0) {
    return false;
  }

  return !brands.some((brand) => GREASE_BRAND_PATTERN.test(brand.brand));
}

/** PluginArray/MimeTypeArray objects or entries do not use native prototypes. */
export function isPluginArrayInconsistent(context: ExtendedWindow): boolean {
  const { plugins, mimeTypes } = context.navigator;
  if (!plugins || !mimeTypes) {
    return false;
  }

  if (context.PluginArray && !(plugins instanceof context.PluginArray)) {
    return true;
  }
  if (context.MimeTypeArray && !(mimeTypes instanceof context.MimeTypeArray)) {
    return true;
  }

  if (context.Plugin) {
    for (let index = 0; index < plugins.length; index += 1) {
      if (!(plugins[index] instanceof context.Plugin)) {
        return true;
      }
    }
  }
  try {
    const firstPlugin = plugins[0];
    if (
      firstPlugin &&
      firstPlugin.toString() !== "[object Plugin]"
    ) {
      return true;
    }
  } catch {
    return true;
  }
  if (context.MimeType) {
    for (let index = 0; index < mimeTypes.length; index += 1) {
      if (!(mimeTypes[index] instanceof context.MimeType)) {
        return true;
      }
    }
  }

  if (plugins.length > 0 && typeof plugins.item === "function") {
    try {
      // Native `PluginArray.item()` takes an `unsigned long`, so 2³² wraps to
      // index 0. Array-backed fakes return `undefined` instead.
      if (plugins.item(4294967296) !== plugins[0]) {
        return true;
      }
      // Real MIME entries link back to the plugin that enables them.
      const mimeType = plugins[0]?.[0];
      if (mimeType && mimeType.enabledPlugin !== plugins[0]) {
        return true;
      }
    } catch {
      return true;
    }
  }

  return false;
}

/** Navigator values a second realm reports, for identity comparison. */
export interface RealmNavigatorSnapshot {
  userAgent?: string;
  platform?: string;
}

/** Operating-system family a User-Agent describes, or `null` when unclear. */
function getOsFamily(userAgent: string | undefined): string | null {
  if (!userAgent) {
    return null;
  }
  if (/Android/i.test(userAgent)) {
    return "android";
  }
  if (/(?:iPhone|iPad|iPod)/i.test(userAgent)) {
    return "ios";
  }
  if (/CrOS/i.test(userAgent)) {
    return "cros";
  }
  if (/Windows|Win64|Win32|WOW64/i.test(userAgent)) {
    return "windows";
  }
  if (/(?:Macintosh|Mac OS X|MacIntel)/i.test(userAgent)) {
    return "macos";
  }
  if (/Linux|X11/i.test(userAgent)) {
    return "linux";
  }

  return null;
}



/** Both values are known and disagree. */
function contradicts<T>(main: T | null, other: T | null): boolean {
  return main !== null && other !== null && main !== other;
}


/** Counts Navigator values that differ between the main realm and another one. */
/**
 * The two realms describe different operating systems.
 *
 * This is the only Navigator disagreement between realms with no legitimate
 * cause. Everything softer turned out to be something a stock browser does:
 * fingerprint protection normalises the locale in the document but not in a
 * worker, and rewrites User-Agent and platform strings unevenly, so locale and
 * raw-string comparisons flag real people. Browser version is out for the same
 * reason — User-Agent reduction and per-site compatibility overrides apply to
 * the document only. `hardwareConcurrency` is not compared at all.
 *
 * What survives is the case that matters most in practice: a spoofing
 * framework claiming Windows to the page while the worker reports the Linux
 * host it actually runs on.
 */
export function hasRealmPersonaMismatch(
  main: RealmNavigatorSnapshot,
  other: RealmNavigatorSnapshot,
): boolean {
  return (
    contradicts(getOsFamily(main.userAgent), getOsFamily(other.userAgent)) ||
    contradicts(getOsFamily(main.platform), getOsFamily(other.platform))
  );
}

/**
 * A fresh same-origin iframe hands back the page's own realm, or disagrees
 * with it about `navigator.webdriver`.
 *
 * Only signals that page and extension content cannot produce are used. An
 * `about:blank` frame is the one realm every content script reaches — ad
 * blockers, privacy tools, and the extensions Chromium forks ship built in all
 * inject there — so anything that injected code could define or proxy is out:
 *
 * - Navigator values are not compared here at all. That is exactly what
 *   fingerprint protection rewrites inconsistently between realms, and
 *   `isWorkerInconsistent` already covers persona spoofing from a worker,
 *   which content scripts do not touch.
 * - `self.get` is not probed, since injected code can define it.
 * - Shared timer functions are not treated as evidence, since a tool that
 *   neuters iframes can proxy them onto the parent's.
 *
 * What remains cannot happen in a real browser: a frame whose `window` or
 * `navigator` *is* the page's object is a stealth patch returning the parent
 * realm, and `webdriver` is set by the browser itself, so the two realms only
 * disagree when a patch reached one and not the other.
 */
export function isIframeInconsistent(context: ExtendedWindow): boolean {
  const parent = context.document.documentElement ?? context.document.body;
  if (!parent?.appendChild) {
    return false;
  }

  const iframe = context.document.createElement("iframe");
  let inconsistent = false;
  try {
    iframe.style.display = "none";
    parent.appendChild(iframe);
    const frame = iframe.contentWindow;
    if (frame) {
      const main = context.navigator;
      const child = frame.navigator;

      const isParentRealm = frame === context || child === main;
      const hasWebDriverDrift =
        Boolean(main.webdriver) !== Boolean(child.webdriver);

      inconsistent = isParentRealm || hasWebDriverDrift;
    }
  } catch {
    inconsistent = false;
  }
  iframe.remove();
  return inconsistent;
}

/** Error stacks contain automation-specific source URLs or injected frames. */
export function isErrorStackAutomation(context: ExtendedWindow): boolean {
  if (!context.Error) {
    return false;
  }

  try {
    return AUTOMATION_STACK_PATTERN.test(new context.Error().stack ?? "");
  } catch {
    return false;
  }
}

/** Screen/viewport matches common untouched automation defaults. */
export function isDefaultAutomationViewport(context: ExtendedWindow): boolean {
  const dimensions = [
    [context.screen.width, context.screen.height],
    [context.innerWidth, context.innerHeight],
  ];

  return dimensions.some(
    ([width, height]) =>
      (width === 800 && height === 600) ||
      (width === 1280 && height === 720),
  );
}

/** Spoofed or implausible CPU/device-memory combinations. */
export function isSuspiciousHardware(context: ExtendedWindow): boolean {
  const cores = context.navigator.hardwareConcurrency;
  const memory = context.navigator.deviceMemory;

  // Engines round `deviceMemory` to a power of two, so an off-grid value was
  // fabricated. Large values are legitimate — real workstations report 32.
  if (typeof memory === "number" && !ALLOWED_DEVICE_MEMORY.includes(memory)) {
    return true;
  }

  if (typeof cores !== "number") {
    return false;
  }

  return (
    !Number.isInteger(cores) ||
    cores < 1 ||
    cores > 128 ||
    (cores > 32 && typeof memory === "number" && memory <= 2)
  );
}

/** Network Information reports the zero-RTT default common in headless contexts. */
export function isZeroConnectionRtt(context: ExtendedWindow): boolean {
  const connection = context.navigator.connection;
  return !/Android/i.test(context.navigator.userAgent) && connection?.rtt === 0;
}

/** A deterministic 1px canvas write was modified on readback. */
export function isCanvasTampered(context: ExtendedWindow): boolean {
  try {
    const canvas = context.document.createElement("canvas");
    canvas.width = 1;
    canvas.height = 1;
    const canvasContext = canvas.getContext("2d");
    if (!canvasContext) {
      return false;
    }

    canvasContext.clearRect(0, 0, 1, 1);
    canvasContext.fillStyle = "#112233";
    canvasContext.fillRect(0, 0, 1, 1);
    const [red, green, blue, alpha] = canvasContext.getImageData(0, 0, 1, 1).data;
    const expected = [17, 34, 51, 255];
    // Colour management on wide-gamut and HDR displays shifts readback by a
    // step or two, so only a deviation larger than that counts as rewritten.
    return [red, green, blue, alpha].some(
      (channel, index) =>
        typeof channel !== "number" ||
        Math.abs(channel - expected[index]!) > CANVAS_CHANNEL_TOLERANCE,
    );
  } catch {
    return false;
  }
}

/**
 * Stable, sparse one-step edits to a flat opaque fill. Uniform colour shifts
 * and random noise belong to different checks. Privacy tools can do this too.
 */
export function hasSparseCanvasNoise(context: ExtendedWindow): boolean {
  try {
    const canvas = context.document.createElement("canvas");
    canvas.width = 128;
    canvas.height = 64;
    const ctx = canvas.getContext("2d");
    if (!ctx) return false;
    ctx.fillStyle = "#61829a";
    ctx.fillRect(0, 0, canvas.width, canvas.height);
    const read = () => ctx.getImageData(0, 0, canvas.width, canvas.height).data;
    const data = read();
    if (data.length !== canvas.width * canvas.height * 4) return false;
    let edits = 0;
    for (let i = 0; i < data.length; i += 4) {
      const dr = Math.abs(data[i] - 97);
      const dg = Math.abs(data[i + 1] - 130);
      const db = Math.abs(data[i + 2] - 154);
      const da = Math.abs(data[i + 3] - 255);
      if (dr > 1 || dg > 1 || db > 1 || da > 1) return false;
      edits += dr + dg + db + da;
    }
    // Require multiple edits, but fewer than 1% of all channels.
    if (edits < 3 || edits >= data.length / 100) return false;
    const repeat = read();
    for (let i = 0; i < data.length; i += 1) {
      if (data[i] !== repeat[i]) return false;
    }
    return true;
  } catch {
    return false;
  }
}

const CANVAS_PROBE_WIDTH = 64;
const CANVAS_PROBE_HEIGHT = 24;

/**
 * Renders a fixed 2D scene and reads its pixels back, or `null` if unavailable.
 *
 * Deliberately reads pixels rather than `toDataURL()`. PNG encoding is not
 * byte-stable — Chromium hands back different encodings of identical pixels on
 * repeated calls — so comparing the encoded strings would flag stock browsers.
 */
function renderCanvasProbe(
  context: ExtendedWindow,
): ArrayLike<number> | null {
  try {
    const canvas = context.document.createElement("canvas");
    canvas.width = CANVAS_PROBE_WIDTH;
    canvas.height = CANVAS_PROBE_HEIGHT;
    const canvasContext = canvas.getContext("2d");
    if (!canvasContext) {
      return null;
    }

    // Text and translucent overlap are what fingerprint scripts hash, so they
    // are what noise injectors perturb. A flat fill alone would not move.
    canvasContext.textBaseline = "top";
    canvasContext.font = "14px 'Arial'";
    canvasContext.fillStyle = "#f60";
    canvasContext.fillRect(0, 0, 44, 12);
    canvasContext.fillStyle = "#069";
    canvasContext.fillText("bot,signal", 2, 2);
    canvasContext.fillStyle = "rgba(102, 204, 0, 0.7)";
    canvasContext.fillText("bot,signal", 4, 6);
    const { data } = canvasContext.getImageData(
      0,
      0,
      CANVAS_PROBE_WIDTH,
      CANVAS_PROBE_HEIGHT,
    );

    return data.length > 0 ? data : null;
  } catch {
    return null;
  }
}

/**
 * Canvas rasterisation changes between two identical renders.
 *
 * Drawing is deterministic within a session on every real engine, and the
 * fingerprint protection that ships in browsers — Brave's farbling, Firefox in
 * resistFingerprinting mode — derives its noise from a per-session, per-origin
 * seed, so it too returns the same pixels twice. Only a spoofer that
 * re-randomises on every call disagrees with itself.
 */
export function isCanvasNoiseInjected(context: ExtendedWindow): boolean {
  const first = renderCanvasProbe(context);
  if (first === null) {
    return false;
  }
  const second = renderCanvasProbe(context);
  if (second === null || second.length !== first.length) {
    return false;
  }

  for (let index = 0; index < first.length; index += 1) {
    if (first[index] !== second[index]) {
      return true;
    }
  }

  return false;
}

/**
 * The IANA time zone `Intl` resolves disagrees with `Date`'s UTC offset.
 *
 * Both read the same host setting, so they cannot legitimately diverge. Tools
 * that relocate a browser by patching one of the two — a `Date.getTimezoneOffset`
 * override, or a CDP timezone override applied to only one realm — split them.
 */
export function isTimezoneInconsistent(context: ExtendedWindow): boolean {
  const intl = context.Intl ?? Intl;
  const dateConstructor = context.Date ?? Date;

  try {
    const zone = intl.DateTimeFormat().resolvedOptions().timeZone;
    if (!zone) {
      return false;
    }

    const now = new dateConstructor();
    const reportedOffset = -now.getTimezoneOffset();
    if (!Number.isFinite(reportedOffset)) {
      return false;
    }

    const parts = new intl.DateTimeFormat("en-US", {
      timeZone: zone,
      hourCycle: "h23",
      year: "numeric",
      month: "2-digit",
      day: "2-digit",
      hour: "2-digit",
      minute: "2-digit",
      second: "2-digit",
    }).formatToParts(now);
    let year = NaN;
    let month = NaN;
    let day = NaN;
    let hour = NaN;
    let minute = NaN;
    let second = NaN;
    for (let i = 0; i < parts.length; i += 1) {
      const part = parts[i];
      if (part.type === "year") year = Number(part.value);
      else if (part.type === "month") month = Number(part.value);
      else if (part.type === "day") day = Number(part.value);
      else if (part.type === "hour") hour = Number(part.value);
      else if (part.type === "minute") minute = Number(part.value);
      else if (part.type === "second") second = Number(part.value);
    }

    // Reading the wall clock of the named zone as if it were UTC turns the
    // difference from the real instant into that zone's offset.
    const asUtc = dateConstructor.UTC(year, month - 1, day, hour, minute, second);
    if (!Number.isFinite(asUtc)) {
      return false;
    }

    // `formatToParts` has no milliseconds, so compare against a truncated instant.
    const zoneOffset = Math.round(
      (asUtc - Math.floor(now.getTime() / 1000) * 1000) / 60000,
    );

    return Math.abs(zoneOffset - reportedOffset) > 1;
  } catch {
    return false;
  }
}

type BrowserEngine = "chromium" | "gecko" | "webkit";

/** The engine the User-Agent implies, or `null` when it names no known browser. */
function getClaimedEngine(userAgent: string): BrowserEngine | null {
  // iOS puts every browser on WebKit regardless of the brand in the UA.
  if (/(?:iPhone|iPad|iPod)/i.test(userAgent)) {
    return "webkit";
  }
  if (/\b(?:Chrome|Chromium|Edg|OPR|SamsungBrowser)\//i.test(userAgent)) {
    return "chromium";
  }
  if (/\bFirefox\//i.test(userAgent)) {
    return "gecko";
  }
  if (/\bVersion\/[^ ]+.*Safari\//i.test(userAgent)) {
    return "webkit";
  }

  return null;
}

/**
 * The JavaScript engine contradicts the browser the User-Agent claims.
 *
 * `eval.toString().length` is 33 in V8 (single-line native source) and 37 in
 * SpiderMonkey and JavaScriptCore, and `InternalError` exists only in
 * SpiderMonkey — neither is touched by User-Agent spoofing.
 */
export function isEngineInconsistent(context: ExtendedWindow): boolean {
  const engine = getClaimedEngine(context.navigator.userAgent);
  if (!engine) {
    return false;
  }

  const hasSpiderMonkeyGlobals =
    getPropertySafely(context, "InternalError") !== undefined ||
    getPropertySafely(context, "mozInnerScreenX") !== undefined;
  if (hasSpiderMonkeyGlobals !== (engine === "gecko")) {
    return true;
  }

  const evaluate = getPropertySafely(context, "eval");
  if (typeof evaluate !== "function") {
    return false;
  }

  let evalLength: number;
  try {
    evalLength = evaluate.toString().length;
  } catch {
    return false;
  }

  // Only the two known native shapes attribute an engine; anything else is a
  // wrapped `eval`, which isNativeFunctionTampered already covers.
  if (evalLength === 33) {
    return engine !== "chromium";
  }
  if (evalLength === 37) {
    return engine === "chromium";
  }

  return false;
}

/**
 * CSS media queries contradict the values `navigator`/`screen` report.
 * Stealth patches override the JS getters but not the CSS engine behind them.
 */
export function isMediaQueryInconsistent(context: ExtendedWindow): boolean {
  const matchMedia = context.matchMedia;
  if (typeof matchMedia !== "function") {
    return false;
  }

  const matches = (query: string): boolean | null => {
    try {
      return matchMedia.call(context, query).matches;
    } catch {
      return null;
    }
  };

  // Only `resolution` is compared. `screen.colorDepth` against the CSS `color`
  // query looked equivalent but is not: Opera 133 on a 10-bit display reports
  // colorDepth 24 while CSS reports 10 bits per channel, so any mapping
  // between them flags a stock browser.

  // Bail out on engines that do not support resolution queries at all.
  if (matches("(min-resolution: 0dppx)") !== true) {
    return false;
  }

  const ratio = context.devicePixelRatio;
  if (typeof ratio !== "number" || !Number.isFinite(ratio) || ratio <= 0) {
    return false;
  }

  // Page zoom and fractional HiDPI scaling make the ratio a long float, so the
  // window scales with it instead of being a fixed epsilon.
  const tolerance = Math.max(ratio * 0.02, 0.02);
  return (
    matches(`(min-resolution: ${ratio - tolerance}dppx)`) === false ||
    matches(`(max-resolution: ${ratio + tolerance}dppx)`) === false
  );
}

/** `screen` reports geometry no display pipeline can produce. */
export function isScreenGeometryInconsistent(context: ExtendedWindow): boolean {
  const screen = context.screen;
  const { width, height, availWidth, availHeight, colorDepth, pixelDepth } =
    screen;

  if (typeof width !== "number" || typeof height !== "number") {
    return false;
  }
  if (!Number.isFinite(width) || !Number.isFinite(height) || width <= 0 || height <= 0) {
    return true;
  }
  // The available area is carved out of the screen, so it can never exceed it.
  if (typeof availWidth === "number" && availWidth > width) {
    return true;
  }
  if (typeof availHeight === "number" && availHeight > height) {
    return true;
  }
  if (typeof colorDepth === "number") {
    if (!ALLOWED_COLOR_DEPTHS.includes(colorDepth)) {
      return true;
    }
    if (typeof pixelDepth === "number" && pixelDepth !== colorDepth) {
      return true;
    }
  }

  const ratio = context.devicePixelRatio;
  return typeof ratio === "number" && (ratio <= 0 || ratio > 8);
}

/**
 * A Chromium build without H.264 — the bundled Chromium that Playwright and
 * unbranded automation images ship, as opposed to Google Chrome.
 */
export function isMissingProprietaryCodecs(context: ExtendedWindow): boolean {
  if (!isChromiumBrowser(context)) {
    return false;
  }

  try {
    const video = context.document.createElement("video");
    if (typeof video.canPlayType !== "function") {
      return false;
    }
    return video.canPlayType('video/mp4; codecs="avc1.42E01E"') === "";
  } catch {
    return false;
  }
}

/** `navigator.webdriver` was patched (own property) or deleted from the prototype */
export function isSuspiciousWebDriverDescriptor(
  context: ExtendedWindow,
): boolean {
  const navigator = context.navigator;

  // Genuine browsers define the getter on Navigator.prototype — an own
  // property means an automation framework redefined it.
  if (Object.prototype.hasOwnProperty.call(navigator, "webdriver")) {
    return true;
  }

  if (!isChromiumBrowser(context)) {
    return false;
  }

  const isNativeNavigator =
    Object.prototype.toString.call(navigator) === "[object Navigator]";

  // Stealth patches sometimes delete the descriptor outright; a Chromium
  // navigator without `webdriver` anywhere on its prototype chain is tampered.
  for (
    let prototype = Object.getPrototypeOf(navigator);
    prototype !== null;
    prototype = Object.getPrototypeOf(prototype)
  ) {
    const descriptor = Object.getOwnPropertyDescriptor(prototype, "webdriver");
    if (descriptor) {
      return isNativeNavigator &&
        (typeof descriptor.get !== "function" ||
          descriptor.set !== undefined ||
          descriptor.enumerable !== true ||
          descriptor.configurable !== true);
    }
  }

  return true;
}
