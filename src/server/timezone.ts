const MINUTES_PER_HOUR = 60;
const MAX_LOCALE_CACHE_SIZE = 1024;
const GMT_OFFSET_PATTERN = /GMT([+-])(\d{1,2})(?::?(\d{2}))?/;
const ALPHA2_REGION_PATTERN = /^[a-z]{2}$/;
const SIMPLE_REGION_TAG_PATTERN = /^[a-z]{2,3}-([a-z]{2})$/;
const SIMPLE_LANG_ONLY_PATTERN = /^[a-z]{2,3}$/;

const REAL_DATE_TIME_FORMAT = Intl.DateTimeFormat;
const offsetFormatters = new Map<string, Intl.DateTimeFormat>();
const offsetByMinute = new Map<string, { minute: number; offset: number | null }>();
const regionCache = new Map<string, string | undefined>();

function getOffsetFormatter(timeZone: string, useCache: boolean): Intl.DateTimeFormat {
  if (!useCache) {
    return new Intl.DateTimeFormat("en-US", {
      timeZone,
      timeZoneName: "shortOffset",
    });
  }
  let formatter = offsetFormatters.get(timeZone);
  if (!formatter) {
    formatter = new REAL_DATE_TIME_FORMAT("en-US", {
      timeZone,
      timeZoneName: "shortOffset",
    });
    offsetFormatters.set(timeZone, formatter);
  }
  return formatter;
}

/** Current UTC offset in minutes for an IANA timezone, or `null` when unknown. */
export function getTimezoneOffsetMinutes(
  timeZone: string,
  at?: Date,
): number | null {
  const useCache = Intl.DateTimeFormat === REAL_DATE_TIME_FORMAT;
  const nowMs = at ? at.getTime() : Date.now();
  const minute = Math.floor(nowMs / 60_000);
  if (useCache) {
    const cached = offsetByMinute.get(timeZone);
    if (cached && cached.minute === minute) {
      return cached.offset;
    }
  }

  let offset: number | null = null;
  try {
    const parts = getOffsetFormatter(timeZone, useCache).formatToParts(at ?? new Date(nowMs));
    let offsetPart: string | undefined;
    for (let i = 0; i < parts.length; i += 1) {
      if (parts[i].type === "timeZoneName") {
        offsetPart = parts[i].value;
        break;
      }
    }

    if (offsetPart) {
      const match = offsetPart.match(GMT_OFFSET_PATTERN);
      if (match) {
        const sign = match[1] === "-" ? -1 : 1;
        const hours = Number(match[2]);
        const minutes = Number(match[3] ?? "0");
        offset = sign * (hours * MINUTES_PER_HOUR + minutes);
      } else if (offsetPart === "GMT") {
        offset = 0;
      }
    }
  } catch {
    offset = null;
  }

  if (useCache) {
    if (offsetByMinute.size >= MAX_LOCALE_CACHE_SIZE) {
      offsetByMinute.clear();
    }
    offsetByMinute.set(timeZone, { minute, offset });
  }
  return offset;
}

/**
 * Whether the client-reported timezone disagrees with the GeoIP timezone by
 * more than `toleranceMinutes` of UTC offset. Different zone names with the
 * same offset (e.g. `Europe/Paris` vs `Europe/Berlin`) do not mismatch.
 */
export function isTimezoneMismatch(
  ipTimezone: string | undefined,
  clientTimezone: string | undefined,
  toleranceMinutes = 60,
): boolean {
  if (!ipTimezone || !clientTimezone) {
    return false;
  }

  if (ipTimezone === clientTimezone) {
    return false;
  }

  const ipOffset = getTimezoneOffsetMinutes(ipTimezone);
  const clientOffset = getTimezoneOffsetMinutes(clientTimezone);

  if (ipOffset === null || clientOffset === null) {
    return false;
  }

  return Math.abs(ipOffset - clientOffset) > toleranceMinutes;
}

const ACCEPT_LANGUAGE_Q_VALUE = /^(?:0(?:\.\d{0,3})?|1(?:\.0{0,3})?)$/;

/** Quality (`q`) parameter from an Accept-Language item; invalid q-values mean not usable. */
function getAcceptLanguageQuality(parameters: string[]): number {
  for (let i = 1; i < parameters.length; i += 1) {
    const trimmed = parameters[i].trim();
    if (trimmed.length >= 2 && (trimmed[0] === "q" || trimmed[0] === "Q") && trimmed[1] === "=") {
      const qualityText = trimmed.slice(2).trim();
      return ACCEPT_LANGUAGE_Q_VALUE.test(qualityText) ? Number(qualityText) : 0;
    }
  }

  return 1;
}

/** Alpha-2 country region from a BCP 47 tag; numeric macroregions are not country claims. */
function getRegionSubtag(languageTag: string): string | undefined {
  const simpleMatch = SIMPLE_REGION_TAG_PATTERN.exec(languageTag);
  if (simpleMatch) {
    return simpleMatch[1];
  }
  if (SIMPLE_LANG_ONLY_PATTERN.test(languageTag)) {
    return undefined;
  }
  if (regionCache.has(languageTag)) {
    return regionCache.get(languageTag);
  }

  let resolved: string | undefined;
  try {
    const region = new Intl.Locale(languageTag).region?.toLowerCase();
    resolved = region && ALPHA2_REGION_PATTERN.test(region) ? region : undefined;
  } catch {
    resolved = undefined;
  }

  if (regionCache.size >= MAX_LOCALE_CACHE_SIZE) {
    regionCache.clear();
  }
  regionCache.set(languageTag, resolved);
  return resolved;
}

/**
 * Whether no Accept-Language alpha-2 country region matches the GeoIP country.
 * Region-less headers (plain `en`) and acceptable wildcards never mismatch.
 */
export function isAcceptLanguageGeoMismatch(
  acceptLanguage: string | undefined,
  ipCountry: string | undefined,
): boolean {
  if (!acceptLanguage || !ipCountry) {
    return false;
  }

  const country = ipCountry.toLowerCase();
  const items = acceptLanguage.split(",");
  let hasRegion = false;

  for (let i = 0; i < items.length; i += 1) {
    const parts = items[i].trim().split(";");
    const tag = parts[0].trim().toLowerCase().replace(/_/g, "-");
    if (tag.length === 0 || getAcceptLanguageQuality(parts) <= 0) {
      continue;
    }
    if (tag === "*") {
      return false;
    }
    const region = getRegionSubtag(tag);
    if (region !== undefined) {
      hasRegion = true;
      if (region === country) {
        return false;
      }
    }
  }

  // Region-less tags like plain `en` carry no location claim — not enough
  // information to call a mismatch.
  return hasRegion;
}

/** Datacenter/hosting IP presenting a residential browser User-Agent. */
export function isDatacenterBrowserMismatch(
  isDatacenterIp: boolean | undefined,
  userAgent: string | undefined,
): boolean {
  if (!isDatacenterIp) {
    return false;
  }

  return /Mozilla\/5\.0 \(/i.test(userAgent ?? "");
}
