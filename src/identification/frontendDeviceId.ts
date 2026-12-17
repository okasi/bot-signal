import type { ExtendedWindow } from "../types.js";
import { readArchitectureComponent, readBrowserComponent, readIntlComponent, readLanguagesComponent, readTimezoneComponent } from "./components.js";
import { sha256Hex } from "./sha256.js";

function regionalSettings(context: ExtendedWindow) {
  return {
    intl: readIntlComponent(context),
    hour12: (context.Intl ?? Intl).DateTimeFormat(undefined, { hour: "numeric" }).resolvedOptions().hour12 ?? null,
  };
}

// Compare formatting conventions without including the current date or time.
function iosFormats(context: ExtendedWindow) {
  try {
    const intl = context.Intl ?? Intl;
    const date = intl.DateTimeFormat(undefined, { dateStyle: "short", timeZone: "UTC" })
      .formatToParts(Date.UTC(2020, 10, 23))
      .map(part => part.type === "literal" ? part.value.trim() : part.type).join("");
    const numbers = intl.NumberFormat().formatToParts(1234567.89)
      .filter(part => part.type === "group" || part.type === "decimal")
      .map(part => part.value.replace(/\s/g, " ")).join("");
    return { date, numbers };
  } catch {
    return null;
  }
}

/** The synchronous profile before font and GPU readings are added. */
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
      // Regional preferences matched across Safari and Brave on the phone.
      // Exact geometry, CPU count, canvas and rendered audio did not.
      const regional = {
        languages: readLanguagesComponent(context)?.toLowerCase() ?? null,
        ...regionalSettings(context),
        formats: iosFormats(context),
      };
      return { origin, os: "ios", shortSideRange: `${lower}-${lower + 31}`, timezone, regional };
    }

    if (!Number.isSafeInteger(maxTouchPoints) || maxTouchPoints < 0) return null;
    const desktop = { origin, os, shortSide, longSide: Math.max(width, height), timezone, touch: maxTouchPoints > 0 };
    if (os !== "macos") return desktop;

    // Safari and Opera GX agreed on the primary language but exposed different lists.
    return {
      ...desktop,
      architecture: readArchitectureComponent(),
      regional: { language: context.navigator.language?.toLowerCase() ?? null, ...regionalSettings(context) },
    };
  } catch {
    return null;
  }
}

export function frontendIdFromProfile(profile: ReturnType<typeof getFrontendDeviceProfile>, limits: number[] | null = null, fonts: string | null = null) {
  if (!profile) return null;
  const { origin, os, timezone } = profile;
  const fields: unknown[] = "shortSideRange" in profile
    ? [origin, os, profile.shortSideRange, timezone, profile.regional]
    : [origin, os, profile.shortSide, profile.longSide, timezone, profile.touch];
  if ("architecture" in profile) fields.push(profile.architecture, profile.regional);
  if (limits) fields.push(limits);
  if (os === "ios" && fonts) fields.push(fonts);
  return "fp1_" + sha256Hex(JSON.stringify(fields)).slice(0, 24);
}
