import type { ExtendedWindow } from "../types.js";
import { collectDeviceComponents, readFontsComponent } from "./components.js";
import { frontendIdFromProfile, getFrontendDeviceProfile } from "./frontendDeviceId.js";
import { sha256Hex } from "./sha256.js";
import type { DeviceComponents } from "./types.js";

// Each family gets one vote regardless of how many features the API exposes.
const families = {
  graphics: ["gpuAdapter", "gpuFeatures", "gpuLimits", "webgl", "webglParams"],
  audio: ["audio", "filterResponse"],
  rendering: ["canvas", "fonts"],
  display: ["screen", "mediaQueries", "touch"],
  compute: ["hardware", "math", "architecture"],
  regional: ["languages", "intl", "formats"],
  media: ["audioCodecs", "videoCodecs"],
} as const;

type Signal = (typeof families)[keyof typeof families][number];
type Readings = Partial<Record<Signal, string | null>>;

export interface FrontendFingerprint {
  deviceId: string;
  /** Origin-scoped digests only. Unavailable readings are omitted. */
  signals: Partial<Record<Signal, string>>;
}

function read(probe: () => string): string | null {
  try {
    return probe();
  } catch {
    return null;
  }
}

async function requestAdapter(context: ExtendedWindow): Promise<GPUAdapter | null> {
  let timer: ReturnType<typeof setTimeout> | undefined;
  try {
    const gpu = context.navigator.gpu;
    if (!gpu) return null;
    return await Promise.race([
      gpu.requestAdapter(),
      new Promise<null>((resolve) => { timer = setTimeout(() => resolve(null), 800); }),
    ]).finally(() => clearTimeout(timer));
  } catch {
    return null;
  }
}

function gpuReadings(adapter: GPUAdapter | null): Readings {
  if (!adapter) return {};
  return {
    gpuAdapter: read(() => [adapter.info.vendor, adapter.info.architecture].filter(Boolean).join("|")),
    gpuFeatures: read(() => Array.from(adapter.features).sort().join("|")),
    gpuLimits: read(() => {
      const l = adapter.limits;
      return [l.maxTextureDimension2D, l.maxTextureDimension3D, l.maxTextureArrayLayers,
        l.maxBindGroups, l.maxUniformBufferBindingSize, l.maxStorageBufferBindingSize,
        l.maxBufferSize, l.maxVertexAttributes, l.maxColorAttachments, l.maxComputeWorkgroupStorageSize,
        l.maxComputeInvocationsPerWorkgroup, l.maxComputeWorkgroupSizeX, l.maxComputeWorkgroupSizeY,
        l.maxComputeWorkgroupSizeZ].join("|");
    }),
  };
}

function usesGpuLimits(os: string | undefined) {
  return os === "macos" || os === "ios";
}

// Verified in Safari and Opera GX on macOS and Safari and Brave on iOS. Reject partial sets
// so missing capabilities never become a separate fingerprint per failure.
function appleGpuLimits(context: ExtendedWindow, adapter: GPUAdapter): number[] | null {
  try {
    const gl = context.document.createElement("canvas").getContext("webgl2");
    if (!gl) return null;
    try {
      const l = adapter.limits;
      const limits = [
        gl.getParameter(gl.MAX_TEXTURE_SIZE), gl.getParameter(gl.MAX_VERTEX_ATTRIBS),
        gl.getParameter(gl.MAX_RENDERBUFFER_SIZE), gl.getParameter(gl.MAX_DRAW_BUFFERS),
        gl.getParameter(gl.MAX_SAMPLES), gl.getParameter(gl.MAX_CUBE_MAP_TEXTURE_SIZE),
        gl.getParameter(gl.MAX_UNIFORM_BLOCK_SIZE), gl.getParameter(gl.MAX_COMBINED_TEXTURE_IMAGE_UNITS),
        l.maxTextureDimension2D, l.maxTextureDimension3D, l.maxVertexAttributes,
        l.maxColorAttachments, l.maxComputeWorkgroupStorageSize, l.maxComputeInvocationsPerWorkgroup,
      ];
      return limits.every(value => Number.isSafeInteger(value) && value > 0) ? limits : null;
    } finally {
      gl.getExtension("WEBGL_lose_context")?.loseContext();
    }
  } catch {
    return null;
  }
}

// A fixed-rate digital filter response. No microphone, output device or playback.
function filterResponse(context: ExtendedWindow): string {
  const Offline = (context as unknown as typeof globalThis).OfflineAudioContext;
  const audio = new Offline(1, 128, 48000);
  const filter = audio.createBiquadFilter();
  filter.type = "lowpass";
  filter.frequency.value = 3200;
  filter.Q.value = 4;
  const frequencies = new Float32Array([60, 250, 1000, 2500, 3200, 4800, 8000, 12000, 16000, 21000]);
  const magnitude = new Float32Array(frequencies.length);
  const phase = new Float32Array(frequencies.length);
  filter.getFrequencyResponse(frequencies, magnitude, phase);
  const values = [...magnitude, ...phase];
  return values.every(Number.isFinite) ? values.map((value) => value.toFixed(6)).join("|") : "";
}

function formats(context: ExtendedWindow): string {
  const intl = context.Intl ?? Intl;
  const date = intl.DateTimeFormat(undefined, {
    timeZone: "UTC", year: "numeric", month: "numeric", day: "numeric", hour: "numeric", minute: "numeric",
  });
  const number = intl.NumberFormat();
  return [date.format(Date.UTC(2020, 10, 23, 17, 8)), number.format(-1234567.89)].join("|");
}

function codecs(context: ExtendedWindow, type: "audio" | "video", formats: string[]): string {
  const element = context.document.createElement(type);
  return formats.map((format) => element.canPlayType(type + "/" + format)).join("|");
}

/**
 * Additional browser evidence. Pass freshly collected components to avoid
 * rendering canvas, fonts and audio twice during the same visit.
 */
export async function collectFrontendFingerprint(
  context: ExtendedWindow,
  components?: DeviceComponents,
): Promise<FrontendFingerprint | null> {
  const profile = getFrontendDeviceProfile(context);
  if (!profile) return null;
  const [base, adapter] = await Promise.all([components ?? collectDeviceComponents(context), requestAdapter(context)]);
  const limits = usesGpuLimits(profile.os) && adapter ? appleGpuLimits(context, adapter) : null;
  const deviceId = frontendIdFromProfile(profile, limits, base.fonts)!;
  const readings: Readings = {
    ...base,
    ...gpuReadings(adapter),
    filterResponse: read(() => filterResponse(context)),
    formats: read(() => formats(context)),
    audioCodecs: read(() => codecs(context, "audio", [
      'mp4; codecs="mp4a.40.2"', 'ogg; codecs="opus"', 'webm; codecs="vorbis"', "flac", "mpeg", "wav",
    ])),
    videoCodecs: read(() => codecs(context, "video", [
      'mp4; codecs="avc1.42E01E"', 'mp4; codecs="hvc1.1.6.L93.B0"', 'mp4; codecs="av01.0.05M.08"',
      'webm; codecs="vp8"', 'webm; codecs="vp9"', 'mp4; codecs="vp09.00.10.08"',
    ])),
  };
  const signals: FrontendFingerprint["signals"] = {};
  for (const names of Object.values(families)) {
    for (const name of names) {
      const value = readings[name];
      if (value && /[^|?]/.test(value)) {
        signals[name] = sha256Hex(JSON.stringify([deviceId, name, value])).slice(0, 24);
      }
    }
  }
  // Browser-specific probes measure similarity without splitting the profile.
  return { deviceId, signals };
}

/** Reuse the font reading from this visit when available. */
export async function getFrontendDeviceId(context: ExtendedWindow, components?: DeviceComponents): Promise<string | null> {
  const profile = getFrontendDeviceProfile(context);
  const adapter = usesGpuLimits(profile?.os) ? await requestAdapter(context) : null;
  const fonts = profile?.os === "ios" ? (components ? components.fonts : readFontsComponent(context)) : null;
  return frontendIdFromProfile(profile, adapter ? appleGpuLimits(context, adapter) : null, fonts);
}

/** Similarity over shared measurements, never a probability of physical identity. */
export function compareFrontendFingerprints(a: FrontendFingerprint, b: FrontendFingerprint) {
  const matched: Signal[] = [];
  const changed: Signal[] = [];
  const unavailable: Signal[] = [];
  const scores: number[] = [];
  const sameProfile = a.deviceId === b.deviceId;
  for (const names of Object.values(families)) {
    let count = 0;
    let equal = 0;
    for (const name of names) {
      const left = a.signals[name];
      const right = b.signals[name];
      if (!sameProfile || !left || !right) {
        unavailable.push(name);
        continue;
      }
      count++;
      if (left === right) {
        matched.push(name);
        equal++;
      } else {
        changed.push(name);
      }
    }
    if (count) scores.push(equal / count);
  }
  const similarity = scores.length >= 3 ? scores.reduce((sum, score) => sum + score, 0) / scores.length : null;
  return { sameProfile, similarity, comparableFamilies: scores.length, matched, changed, unavailable };
}
