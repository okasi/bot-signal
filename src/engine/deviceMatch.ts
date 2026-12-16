import type { DeviceComponents } from "../identification/types.js";
import { hmac, randomId } from "./crypto.js";
import type { ComponentDigests } from "./matching.js";
import type { VisitorRecord, VisitorStore } from "./types.js";

// Keep browser-specific representations out of the device index only.
export async function deviceKeys(c: DeviceComponents, salt: string, ip?: string) {
  const platform = c.platform?.toLowerCase().replace(/^macintel$/, "macos").replace(/^win32$/, "windows");
  const cores = c.hardware?.split("|")[0];
  const screen = c.screen?.split("x").slice(0, 2).join("x");
  const parts = [platform, cores, screen, c.touch, c.fonts, c.timezone, c.languages?.split(",")[0]];
  if (cores === "?" || !parts.every(Boolean)) return [];
  const keys = ["d1:" + await hmac(salt, "device\0" + JSON.stringify(parts))];
  const os = c.browser?.split("/")[1];
  if (ip && os && os !== "other" && c.architecture) {
    const local = [ip, os, platform, c.screen, c.touch, c.architecture, c.timezone, c.languages?.split("-")[0]];
    keys.push("dn1:" + await hmac(salt, "network-device\0" + JSON.stringify(local)));
  }
  return keys;
}

const SUPPORTING = ["intl", "languages", "webgl", "math", "mediaQueries"] as const;

function agreement(a: ComponentDigests, b: ComponentDigests): number {
  return SUPPORTING.filter((name) => a[name] !== undefined && a[name] === b[name]).length / SUPPORTING.length;
}

export async function matchDevice(
  store: VisitorStore,
  previous: VisitorRecord | undefined,
  [key, networkKey]: string[],
  timestamp: number,
  digests: ComponentDigests,
) {
  if (previous?.deviceId) {
    return {
      deviceId: previous.deviceId,
      deviceConfidence: key && previous.indexKeys.includes(key)
        ? Math.min(previous.deviceLinkConfidence ?? 1, agreement(digests, previous.digests))
        : 0,
    };
  }

  const scores = new Map<string, number>();
  if (key) {
    for (const candidate of await store.findCandidates([key])) {
      const score = agreement(digests, candidate.digests);
      if (candidate.deviceId && score >= 0.4) {
        const capped = Math.min(candidate.deviceLinkConfidence ?? 1, score);
        scores.set(candidate.deviceId, Math.max(scores.get(candidate.deviceId) ?? 0, capped));
      }
    }
  }
  // Engines can cap core counts and expose different font sets. Only use
  // network evidence for a recent different browser when no strong group fits.
  if (!scores.size && networkKey) {
    for (const candidate of await store.findCandidates([networkKey])) {
      if (candidate.deviceId && candidate.digests.browser !== digests.browser &&
          timestamp - candidate.lastSeenAt <= 15 * 60_000) {
        scores.set(candidate.deviceId, 0.2);
      }
    }
  }
  const [match] = scores;
  if (match && scores.size === 1) return { deviceId: match[0], deviceConfidence: match[1] };
  return { deviceId: randomId(15), deviceConfidence: 0 };
}
