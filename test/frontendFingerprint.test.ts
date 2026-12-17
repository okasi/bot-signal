import { describe, expect, it, vi } from "vitest";
import { getFrontendDeviceId, collectFrontendFingerprint, compareFrontendFingerprints, DEVICE_COMPONENT_NAMES } from "../src/browser.js";
import type { DeviceComponents, FrontendFingerprint } from "../src/browser.js";
import type { ExtendedWindow } from "../src/types.js";

const components = Object.fromEntries(DEVICE_COMPONENT_NAMES.map(name => [name, null])) as DeviceComponents;

function browser(gpu?: unknown, overrides = {}) {
  return {
    navigator: { userAgent: "iPhone", gpu },
    location: { origin: "https://example.org" },
    screen: { width: 393, height: 852 },
    ...overrides,
  } as unknown as ExtendedWindow;
}

const adapter = {
  features: new Set(["shader-f16", "timestamp-query"]),
  info: { vendor: "Example", architecture: "Tile" },
  limits: { maxTextureDimension2D: 16384, maxBindGroups: 4 },
};

function richContext(features = adapter.features, sample = 0.125) {
  return browser({ requestAdapter: async () => ({ ...adapter, features }) }, {
    OfflineAudioContext: class {
      createBiquadFilter() {
        return {
          frequency: {}, Q: {},
          getFrequencyResponse(_: Float32Array, magnitudes: Float32Array) { magnitudes.fill(sample); },
        };
      }
    },
    document: { createElement: () => ({ canPlayType: (mime: string) => mime.includes("mp4") ? "probably" : "" }) },
  });
}

describe("frontend fingerprint", () => {
  it("returns the scan ID directly and preserves null for unavailable profiles", async () => {
    const scan = await collectFrontendFingerprint(richContext(), components);
    expect(await getFrontendDeviceId(richContext(), components)).toBe(scan!.deviceId);
    expect(Object.keys(scan!)).toEqual(["deviceId", "signals"]);
    expect(await getFrontendDeviceId(browser(undefined, { screen: null }))).toBeNull();
  });

  it("distinguishes iOS font availability and format overrides with the same locale", async () => {
    const phone = (separator: string) => browser(undefined, {
      Intl: {
        DateTimeFormat: Intl.DateTimeFormat,
        NumberFormat: () => ({
          resolvedOptions: () => Intl.NumberFormat().resolvedOptions(),
          formatToParts: () => [{ type: "integer", value: "1" }, { type: "group", value: separator },
            { type: "decimal", value: "." }],
        }),
      },
    });
    const first = phone(" ");
    const id = await getFrontendDeviceId(first, components);
    expect(id).toBeTruthy();
    expect(await getFrontendDeviceId(phone("\u202f"), components)).toBe(id);
    expect(await getFrontendDeviceId(phone(","), components)).not.toBe(id);
    const changed = { ...components, fonts: "other-font-set" };
    const scan = await collectFrontendFingerprint(first, changed);
    expect(scan!.deviceId).not.toBe(id);
    expect(await getFrontendDeviceId(first, changed)).toBe(scan!.deviceId);
  });

  it("uses a canonical feature order and never returns raw signals", async () => {
    const first = (await collectFrontendFingerprint(richContext(), { ...components, audio: "oscillator" }))!;
    const second = await collectFrontendFingerprint(richContext(new Set([...adapter.features].reverse())), { ...components, audio: "oscillator" });
    expect(first).toEqual(second);
    expect(first.deviceId).toMatch(/^fp1_[0-9a-f]{24}$/);
    expect(Object.keys(first.signals)).toEqual([
      "gpuAdapter", "gpuFeatures", "gpuLimits", "audio", "filterResponse", "formats", "audioCodecs", "videoCodecs",
    ]);
    expect(JSON.stringify(first)).not.toMatch(/Example|timestamp-query|oscillator/);
    const changed = (await collectFrontendFingerprint(richContext(new Set(["shader-f16"]), 0.4), components))!;
    expect(changed.deviceId).toBe(first.deviceId);
    const comparison = compareFrontendFingerprints(first, changed);
    expect(comparison.changed).toEqual(["gpuFeatures", "filterResponse"]);
    expect(comparison.unavailable).toContain("audio");
    expect(comparison.similarity).toBeCloseTo((2 / 3 + 0 + 1 + 1) / 4);
  });

  it("keeps browser-dependent readings out of iOS and desktop IDs", async () => {
    const scan = (canvas: string, languages: string, context = browser()) =>
      collectFrontendFingerprint(context, { ...components, canvas, languages });
    const first = (await scan("pixels1", "en", richContext()))!;
    const reload = (await scan("pixels2", "en", richContext()))!;
    expect(reload.deviceId).toBe(first.deviceId);
    expect(compareFrontendFingerprints(first, reload).changed).toEqual(["canvas"]);
    const changed = (await scan("pixels2", "fr", richContext()))!;
    expect(changed.deviceId).toBe(first.deviceId);
    expect(compareFrontendFingerprints(first, changed).changed).toEqual(["canvas", "languages"]);
    const desktop = browser(undefined, { navigator: { userAgent: "Windows NT", maxTouchPoints: 0 } });
    expect((await scan("a", "en", desktop))!.deviceId)
      .toBe((await scan("b", "en", desktop))!.deviceId);
  });

  it.each(["Macintosh", "iPhone"])("uses all 14 limits on %s and falls back on incomplete sets", async userAgent => {
    const webgl = ["MAX_TEXTURE_SIZE", "MAX_VERTEX_ATTRIBS", "MAX_RENDERBUFFER_SIZE", "MAX_DRAW_BUFFERS",
      "MAX_SAMPLES", "MAX_CUBE_MAP_TEXTURE_SIZE", "MAX_UNIFORM_BLOCK_SIZE", "MAX_COMBINED_TEXTURE_IMAGE_UNITS"];
    const webgpu = ["maxTextureDimension2D", "maxTextureDimension3D", "maxVertexAttributes",
      "maxColorAttachments", "maxComputeWorkgroupStorageSize", "maxComputeInvocationsPerWorkgroup"];
    const values: Record<string, number> = Object.fromEntries([...webgl, ...webgpu].map(key => [key, 16]));
    const requestAdapter = vi.fn(async () => ({ ...adapter, limits: values }));
    const loseContext = vi.fn();
    const gl = {
      ...Object.fromEntries(webgl.map(key => [key, key])),
      getParameter: (key: string) => values[key],
      getExtension: () => ({ loseContext }),
    };
    const device = browser(undefined, {
      navigator: { userAgent, maxTouchPoints: 0, gpu: { requestAdapter } },
      document: { createElement: () => ({ getContext: () => gl }) },
    });
    const first = (await collectFrontendFingerprint(device, components))!.deviceId;
    expect(requestAdapter).toHaveBeenCalledTimes(1);
    expect(loseContext).toHaveBeenCalledOnce();
    expect(await getFrontendDeviceId(device)).toBe(first);
    for (const key of [...webgl, ...webgpu]) {
      values[key]++;
      expect(await getFrontendDeviceId(device)).not.toBe(first);
      values[key]--;
    }
    Object.assign(values, { maxBindGroups: 11, maxBufferSize: 1024, maxStorageBufferBindingSize: 128 });
    expect(await getFrontendDeviceId(device)).toBe(first);
    values.MAX_SAMPLES = 0;
    const fallback = await getFrontendDeviceId(device);
    expect(fallback).not.toBe(first);
    expect(await getFrontendDeviceId({ ...device, document: undefined } as unknown as ExtendedWindow)).toBe(fallback);
    expect(await getFrontendDeviceId(browser(undefined, {
      navigator: device.navigator, document: { createElement: () => ({ getContext: () => null }) },
    }))).toBe(fallback);
  });

  it("matches Safari and Opera on one Mac even with different graphics and audio", async () => {
    const mac = (brand: string) => browser(undefined, {
      navigator: { userAgent: "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) " + brand, maxTouchPoints: 0 },
    });
    const a = (await collectFrontendFingerprint(mac("Version/26 Safari/605"), { ...components, audio: "a", webgl: "Apple" }))!;
    const b = (await collectFrontendFingerprint(mac("Chrome/145 OPR/130"), { ...components, audio: "b", webgl: "ANGLE" }))!;
    expect(a.deviceId).toBe(b.deviceId);
    expect(compareFrontendFingerprints(a, b).changed).toEqual(["webgl", "audio"]);
    expect(await getFrontendDeviceId(browser())).not.toBe(a.deviceId);
  });

  it("keeps other measurements when an API fails or returns invalid data", async () => {
    for (const gpu of [undefined, { requestAdapter: () => null }, { requestAdapter: async () => { throw Error(); } }]) {
      const result = await collectFrontendFingerprint(browser(gpu), components);
      expect(Object.keys(result!.signals)).toEqual(["formats"]);
    }
    const blocked = await collectFrontendFingerprint(browser({ requestAdapter: () => ({}) }), components);
    expect(Object.keys(blocked!.signals)).toEqual(["formats"]);
    expect((await collectFrontendFingerprint(richContext(new Set(), NaN), components))!.signals.filterResponse).toBeUndefined();
    expect(await collectFrontendFingerprint(browser(undefined, { Intl: { DateTimeFormat: () => ({ resolvedOptions: () => ({ timeZone: "UTC" }) }) } }), components)).toMatchObject({ signals: {} });
    expect(await collectFrontendFingerprint(browser(undefined, { screen: null }))).toBeNull();
  });

  it("bounds a stalled GPU request and collects components when omitted", async () => {
    vi.useFakeTimers();
    try {
      const task = collectFrontendFingerprint(browser({ requestAdapter: () => new Promise(() => {}) }));
      await vi.advanceTimersByTimeAsync(801);
      const result = await task;
      expect(result!.signals.math).toBeDefined();
      expect(result!.signals.gpuAdapter).toBeUndefined();
    } finally { vi.useRealTimers(); }
  });

  it("does not score missing evidence or unrelated base profiles", () => {
    const a: FrontendFingerprint = { deviceId: "a", signals: { audio: "x", fonts: "f" } };
    expect(compareFrontendFingerprints(a, a).similarity).toBeNull();
    expect(compareFrontendFingerprints(a, { ...a, deviceId: "b", signals: { audio: "different" } })).toMatchObject({
      sameProfile: false, matched: [], changed: [], similarity: null, comparableFamilies: 0,
    });
  });
});
