import type { ExtendedWindow } from "../types.js";
import { readBrowserComponent, readTimezoneComponent } from "./components.js";
import { sha256Hex } from "./sha256.js";

/**
 * Stateless, origin-scoped profile fingerprint. Identical configurations
 * collide, so this cannot establish physical identity or authenticate a user.
 */
export function getFrontendDeviceId(context: ExtendedWindow): string | null {
  try {
    const origin = context.location.origin;
    const os = readBrowserComponent(context)?.split("/")[1];
    const timezone = readTimezoneComponent(context);
    const { width, height } = context.screen;
    const touch = context.navigator.maxTouchPoints;
    if (!origin || origin === "null" || !os || os === "other" || !timezone ||
        ![width, height].every((n) => Number.isSafeInteger(n) && n > 0) ||
        !Number.isSafeInteger(touch) || touch < 0) return null;

    // Ignore rotation, window dimensions, zoom, colour depth and browser brand.
    const profile = [origin, os, Math.min(width, height), Math.max(width, height), timezone, touch > 0];
    return "fp1_" + sha256Hex(JSON.stringify(profile)).slice(0, 24);
  } catch {
    return null;
  }
}
