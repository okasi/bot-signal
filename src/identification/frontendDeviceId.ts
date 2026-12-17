import type { ExtendedWindow } from "../types.js";
import { readBrowserComponent, readTimezoneComponent } from "./components.js";
import { sha256Hex } from "./sha256.js";

/** The exact normalized inputs used by the local fingerprint, for diagnostics. */
export function getFrontendDeviceProfile(context: ExtendedWindow) {
  try {
    const origin = context.location.origin;
    const os = readBrowserComponent(context)?.split("/")[1];
    const timezone = readTimezoneComponent(context);
    const { width, height } = context.screen;
    const { maxTouchPoints, userAgent, platform } = context.navigator;
    if (!origin || origin === "null" || !os || os === "other" || !timezone ||
        ![width, height].every((n) => Number.isSafeInteger(n) && n > 0)) return null;

    // Request Desktop Website can present a Macintosh UA on iOS. CriOS is
    // specific to Chrome on iOS, even when the mobile token disappears.
    const shortSide = Math.min(width, height);
    if (os === "ios" || (os === "macos" && (
      /CriOS\//i.test(userAgent) || /^(iPhone|iPad|iPod)$/.test(platform) ||
      (platform === "MacIntel" && maxTouchPoints > 1)
    ))) {
      // Safari and Brave on one iPhone 15 Pro reported 414 and 393 CSS
      // pixels. A 32px band tolerates that difference without using height.
      const lower = Math.floor(shortSide / 32) * 32;
      return { origin, os: "ios", shortSideRange: `${lower}-${lower + 31}`, timezone };
    }

    if (!Number.isSafeInteger(maxTouchPoints) || maxTouchPoints < 0) return null;
    return { origin, os, shortSide, longSide: Math.max(width, height), timezone, touch: maxTouchPoints > 0 };
  } catch {
    return null;
  }
}

/**
 * Stateless, origin-scoped profile fingerprint. Identical configurations
 * collide, so this cannot establish physical identity or authenticate a user.
 */
export function getFrontendDeviceId(context: ExtendedWindow): string | null {
  return frontendIdFromProfile(getFrontendDeviceProfile(context));
}

export function frontendIdFromProfile(profile: ReturnType<typeof getFrontendDeviceProfile>) {
  if (!profile) return null;
  const { origin, os, shortSide, shortSideRange, longSide, timezone, touch } = profile;
  const fields = os === "ios"
    ? [origin, os, shortSideRange, timezone]
    : [origin, os, shortSide, longSide, timezone, touch];
  return "fp1_" + sha256Hex(JSON.stringify(fields)).slice(0, 24);
}
