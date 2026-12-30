import type { ServerClientContext } from "./types.js";

/** Fetch `Headers`, or a plain object such as Node's `req.headers`. */
export type HeadersLike =
  | { get(name: string): string | null }
  | Record<string, string | string[] | undefined>;

function createHeaderReader(headers: HeadersLike): (name: string) => string | undefined {
  if (typeof headers.get === "function") {
    const source = headers as { get(name: string): string | null };
    return (name) => source.get(name) ?? undefined;
  }
  const values = new Map<string, string | undefined>();
  for (const [name, value] of Object.entries(headers as Record<string, string | string[] | undefined>)) {
    values.set(name.toLowerCase(), Array.isArray(value) ? value.join(", ") : value);
  }
  return (name) => values.get(name);
}

/**
 * Reads every request header the server signals use. The client IP, TLS
 * fingerprint and crawler verdict are left out on purpose: only your own
 * infrastructure can vouch for those, so add them yourself.
 *
 * `isHttps` comes from `x-forwarded-proto` and stays `undefined` without it.
 */
export function contextFromHeaders(headers: HeadersLike): ServerClientContext {
  const read = createHeaderReader(headers);
  const protocol = read("x-forwarded-proto")?.split(",")[0]?.trim().toLowerCase();
  return {
    userAgent: read("user-agent"),
    acceptLanguage: read("accept-language"),
    secChUa: read("sec-ch-ua"),
    secChUaPlatform: read("sec-ch-ua-platform"),
    secChUaMobile: read("sec-ch-ua-mobile"),
    secFetchSite: read("sec-fetch-site"),
    secFetchMode: read("sec-fetch-mode"),
    secFetchDest: read("sec-fetch-dest"),
    isHttps: protocol ? protocol === "https" : undefined,
  };
}
