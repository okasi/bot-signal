import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

// Track data dirs for which we've already emitted the "no data" warning.
const warnedAboutMissingData = new Set<string>();

/** Result of matching one IP against the bundled blocklists. */
export interface IpListMatchResult {
  /** IP falls inside a known datacenter/hosting provider range */
  isDatacenterIp: boolean;
  /** IP appears on the AbuseIPDB 30-day blocklist */
  isAbuseListedIp: boolean;
  /** IP is an iCloud Private Relay egress address */
  isIcloudPrivateRelay: boolean;
  /** Provider name when `isDatacenterIp` is true (e.g. `Amazon AWS`) */
  datacenterProvider?: string;
  /** ISO country code of the relay egress when `isIcloudPrivateRelay` is true */
  icloudRelayCountry?: string;
}

/** Pre-parsed blocklist matcher. Create once and reuse — see {@link getIpListChecker}. */
export interface IpListChecker {
  /** Match an IPv4 or IPv6 address against all bundled lists. Invalid input matches nothing. */
  check(ip: string): IpListMatchResult;
  /** Entry counts loaded from the data directory. */
  stats: {
    abuseIpCount: number;
    datacenterRangeCount: number;
    icloudRelayRangeCount: number;
  };
}

// ---------------------------------------------------------------------------
// IP parsing — zero-allocation char-code parser.
// IPv4 addresses become unsigned 32-bit numbers; IPv6 addresses become four
// unsigned 32-bit words (converted to bigint only at the public parseIp API).
// ---------------------------------------------------------------------------

export type ParsedIp =
  | { kind: "ipv4"; value: number; canonical: string }
  | { kind: "ipv6"; value: bigint; canonical: string };

const ipv6Groups = new Uint16Array(8);
const parsedV6Words = new Uint32Array(4);
// Reused across synchronous parseIpIntoScratch calls to avoid allocating on hot paths.
let parsedV4Value = 0;

function findChar(input: string, charCode: number, start: number, end: number): number {
  for (let i = start; i < end; i += 1) {
    if (input.charCodeAt(i) === charCode) {
      return i;
    }
  }
  return -1;
}

function parseIpv4Slice(input: string, start: number, end: number): number {
  let octet = 0;
  let octetDigits = 0;
  let dotCount = 0;
  let value = 0;

  for (let i = start; i < end; i += 1) {
    const code = input.charCodeAt(i);
    if (code >= 48 && code <= 57) {
      if (octetDigits === 1 && octet === 0) {
        return -1;
      }
      octet = octet * 10 + (code - 48);
      octetDigits += 1;
      if (octetDigits > 3 || octet > 255) {
        return -1;
      }
    } else if (code === 46) {
      if (octetDigits === 0 || dotCount === 3) {
        return -1;
      }
      value = value * 256 + octet;
      octet = 0;
      octetDigits = 0;
      dotCount += 1;
    } else {
      return -1;
    }
  }

  if (dotCount !== 3 || octetDigits === 0) {
    return -1;
  }

  return value * 256 + octet;
}

function formatIpv4(value: number): string {
  return `${(value >>> 24) & 0xff}.${(value >>> 16) & 0xff}.${(value >>> 8) & 0xff}.${value & 0xff}`;
}

function hexDigitValue(code: number): number {
  if (code >= 48 && code <= 57) return code - 48;
  if (code >= 97 && code <= 102) return code - 87;
  if (code >= 65 && code <= 70) return code - 55;
  return -1;
}

function parseIpv6IntoScratch(input: string, start: number, end: number): 0 | 4 | 6 {
  // Strip zone index (fe80::1%eth0) — irrelevant for list matching.
  const percentIndex = findChar(input, 37, start, end);
  if (percentIndex !== -1) {
    end = percentIndex;
  }

  // Embedded IPv4 tail (::ffff:192.0.2.1) → two trailing 16-bit groups.
  let maxGroups = 8;
  let v4Tail = -1;
  const dotIndex = findChar(input, 46, start, end);
  if (dotIndex !== -1) {
    let lastColon = end - 1;
    while (input.charCodeAt(lastColon) !== 58) {
      lastColon -= 1;
    }
    v4Tail = parseIpv4Slice(input, lastColon + 1, end);
    if (v4Tail < 0) {
      return 0;
    }
    maxGroups = 6;
    end = lastColon > start && input.charCodeAt(lastColon - 1) === 58
      ? lastColon + 1
      : lastColon;
  }

  if (start >= end) {
    return 0;
  }

  let doubleColonAt = -1;
  let count = 0;
  let i = start;

  while (i < end) {
    if (input.charCodeAt(i) === 58) {
      if (i + 1 < end && input.charCodeAt(i + 1) === 58) {
        if (doubleColonAt !== -1) {
          return 0;
        }
        doubleColonAt = count;
        i += 2;
        if (i === end) {
          break;
        }
        continue;
      }
      // Leading single ':' or consecutive single ':' is invalid.
      return 0;
    }

    if (count === maxGroups) {
      return 0;
    }

    let group = 0;
    let digits = 0;
    while (i < end) {
      const digit = hexDigitValue(input.charCodeAt(i));
      if (digit === -1) {
        break;
      }
      if (digits === 4) {
        return 0;
      }
      group = (group << 4) | digit;
      digits += 1;
      i += 1;
    }

    if (digits === 0) {
      return 0;
    }

    ipv6Groups[count] = group;
    count += 1;

    if (i < end) {
      if (input.charCodeAt(i) !== 58) {
        return 0;
      }
      if (i + 1 < end && input.charCodeAt(i + 1) === 58) {
        continue;
      }
      i += 1;
      if (i === end) {
        return 0;
      }
    }
  }

  if (doubleColonAt === -1) {
    if (count !== maxGroups) {
      return 0;
    }
  } else {
    if (count >= maxGroups) {
      return 0;
    }
    const missing = maxGroups - count;
    for (let j = count - 1; j >= doubleColonAt; j -= 1) {
      ipv6Groups[j + missing] = ipv6Groups[j];
    }
    for (let j = doubleColonAt; j < doubleColonAt + missing; j += 1) {
      ipv6Groups[j] = 0;
    }
  }

  if (v4Tail >= 0) {
    ipv6Groups[6] = (v4Tail >>> 16) & 0xffff;
    ipv6Groups[7] = v4Tail & 0xffff;
  }

  // IPv4-mapped (::ffff:a.b.c.d) → canonical IPv4 so all lists apply.
  if (
    ipv6Groups[0] === 0 &&
    ipv6Groups[1] === 0 &&
    ipv6Groups[2] === 0 &&
    ipv6Groups[3] === 0 &&
    ipv6Groups[4] === 0 &&
    ipv6Groups[5] === 0xffff
  ) {
    parsedV4Value = ((ipv6Groups[6] << 16) | ipv6Groups[7]) >>> 0;
    return 4;
  }

  parsedV6Words[0] = ((ipv6Groups[0] << 16) | ipv6Groups[1]) >>> 0;
  parsedV6Words[1] = ((ipv6Groups[2] << 16) | ipv6Groups[3]) >>> 0;
  parsedV6Words[2] = ((ipv6Groups[4] << 16) | ipv6Groups[5]) >>> 0;
  parsedV6Words[3] = ((ipv6Groups[6] << 16) | ipv6Groups[7]) >>> 0;
  return 6;
}

function v6WordsToBigInt(w0: number, w1: number, w2: number, w3: number): bigint {
  return (
    (BigInt(w0) << 96n) |
    (BigInt(w1) << 64n) |
    (BigInt(w2) << 32n) |
    BigInt(w3)
  );
}

function formatIpv6(value: bigint): string {
  const canonicalGroups: string[] = [];
  for (let index = 7; index >= 0; index -= 1) {
    canonicalGroups.push(((value >> BigInt(index * 16)) & 0xffffn).toString(16));
  }
  return canonicalGroups.join(":");
}

function parseIpIntoScratch(input: string, start: number, end: number): 0 | 4 | 6 {
  while (start < end && input.charCodeAt(start) <= 32) start += 1;
  while (end > start && input.charCodeAt(end - 1) <= 32) end -= 1;
  if (start >= end) {
    return 0;
  }

  if (findChar(input, 58, start, end) !== -1) {
    return parseIpv6IntoScratch(input, start, end);
  }

  const v4 = parseIpv4Slice(input, start, end);
  if (v4 >= 0) {
    parsedV4Value = v4;
    return 4;
  }

  return 0;
}

/**
 * Parses an IPv4 or IPv6 address. IPv4-mapped IPv6 addresses (`::ffff:1.2.3.4`)
 * normalize to IPv4 so proxies handing over mapped addresses still match.
 * Returns `null` for anything that is not a valid address.
 */
export function parseIp(address: string): ParsedIp | null {
  const kind = parseIpIntoScratch(address, 0, address.length);
  if (kind === 0) {
    return null;
  }

  if (kind === 4) {
    return { kind: "ipv4", value: parsedV4Value, canonical: formatIpv4(parsedV4Value) };
  }

  const value = v6WordsToBigInt(
    parsedV6Words[0],
    parsedV6Words[1],
    parsedV6Words[2],
    parsedV6Words[3],
  );
  return { kind: "ipv6", value, canonical: formatIpv6(value) };
}

// ---------------------------------------------------------------------------
// Interval matching — lists are parsed once into flat sorted typed arrays,
// lookups are binary searches. IPv4 and IPv6 live in separate spaces.
// ---------------------------------------------------------------------------

interface V4IntervalBuilder {
  starts: number[];
  ends: number[];
  payloads: string[];
}

interface V6IntervalBuilder {
  // 8 uint32 words per interval: [s0, s1, s2, s3, e0, e1, e2, e3]
  bounds: number[];
  payloads: string[];
}

interface IntervalSetBuilder {
  v4: V4IntervalBuilder;
  v6: V6IntervalBuilder;
  size: number;
}

interface IntervalSet {
  v4Starts: Uint32Array;
  v4Ends: Uint32Array;
  v4Payloads: string[];
  v6Bounds: Uint32Array;
  v6Payloads: string[];
  size: number;
}

function createIntervalSetBuilder(): IntervalSetBuilder {
  return {
    v4: { starts: [], ends: [], payloads: [] },
    v6: { bounds: [], payloads: [] },
    size: 0,
  };
}

function compareV6Words(
  a0: number, a1: number, a2: number, a3: number,
  b0: number, b1: number, b2: number, b3: number,
): number {
  if (a0 !== b0) return a0 < b0 ? -1 : 1;
  if (a1 !== b1) return a1 < b1 ? -1 : 1;
  if (a2 !== b2) return a2 < b2 ? -1 : 1;
  return a3 === b3 ? 0 : a3 < b3 ? -1 : 1;
}

function v6WordMask(prefix: number, wordIndex: number): number {
  const bits = prefix - wordIndex * 32;
  if (bits >= 32) return 0xffffffff;
  if (bits <= 0) return 0;
  return (0xffffffff << (32 - bits)) >>> 0;
}

function parsePrefixLength(input: string, start: number, end: number): number {
  while (start < end && input.charCodeAt(start) <= 32) start += 1;
  while (end > start && input.charCodeAt(end - 1) <= 32) end -= 1;
  if (start >= end) {
    return -1;
  }
  let value = 0;
  for (let i = start; i < end; i += 1) {
    const code = input.charCodeAt(i);
    if (code < 48 || code > 57) {
      return -1;
    }
    value = value * 10 + (code - 48);
    if (value > 128) {
      return -1;
    }
  }
  return value;
}

function addCidrSlice(
  set: IntervalSetBuilder,
  content: string,
  start: number,
  end: number,
  payload: string,
): void {
  const slashIndex = findChar(content, 47, start, end);
  if (slashIndex === -1) {
    return;
  }

  const prefix = parsePrefixLength(content, slashIndex + 1, end);
  if (prefix < 0) {
    return;
  }

  const kind = parseIpIntoScratch(content, start, slashIndex);
  if (kind === 0) {
    return;
  }

  if (kind === 4) {
    if (prefix > 32) {
      return;
    }
    const size = 2 ** (32 - prefix);
    const rangeStart = Math.floor(parsedV4Value / size) * size;
    set.v4.starts.push(rangeStart);
    set.v4.ends.push(rangeStart + size - 1);
    set.v4.payloads.push(payload);
  } else {
    const m0 = v6WordMask(prefix, 0);
    const m1 = v6WordMask(prefix, 1);
    const m2 = v6WordMask(prefix, 2);
    const m3 = v6WordMask(prefix, 3);
    const w0 = parsedV6Words[0];
    const w1 = parsedV6Words[1];
    const w2 = parsedV6Words[2];
    const w3 = parsedV6Words[3];
    set.v6.bounds.push(
      (w0 & m0) >>> 0,
      (w1 & m1) >>> 0,
      (w2 & m2) >>> 0,
      (w3 & m3) >>> 0,
      (w0 | ~m0) >>> 0,
      (w1 | ~m1) >>> 0,
      (w2 | ~m2) >>> 0,
      (w3 | ~m3) >>> 0,
    );
    set.v6.payloads.push(payload);
  }

  set.size += 1;
}

function addRangeSlice(
  set: IntervalSetBuilder,
  content: string,
  startA: number,
  endA: number,
  startB: number,
  endB: number,
  payload: string,
): void {
  const startKind = parseIpIntoScratch(content, startA, endA);
  if (startKind === 0) {
    return;
  }
  const sV4 = parsedV4Value;
  const s0 = parsedV6Words[0];
  const s1 = parsedV6Words[1];
  const s2 = parsedV6Words[2];
  const s3 = parsedV6Words[3];

  const endKind = parseIpIntoScratch(content, startB, endB);
  if (endKind !== startKind) {
    return;
  }

  if (startKind === 4) {
    if (sV4 > parsedV4Value) {
      return;
    }
    set.v4.starts.push(sV4);
    set.v4.ends.push(parsedV4Value);
    set.v4.payloads.push(payload);
    set.size += 1;
  } else {
    const e0 = parsedV6Words[0];
    const e1 = parsedV6Words[1];
    const e2 = parsedV6Words[2];
    const e3 = parsedV6Words[3];
    if (compareV6Words(s0, s1, s2, s3, e0, e1, e2, e3) > 0) {
      return;
    }
    set.v6.bounds.push(s0, s1, s2, s3, e0, e1, e2, e3);
    set.v6.payloads.push(payload);
    set.size += 1;
  }
}

function finalizeIntervalSet(builder: IntervalSetBuilder): IntervalSet {
  const v4Count = builder.v4.payloads.length;
  const v4Starts = new Uint32Array(v4Count);
  const v4Ends = new Uint32Array(v4Count);
  let v4Payloads = builder.v4.payloads;
  let v4Sorted = true;
  for (let i = 1; i < v4Count; i += 1) {
    if (builder.v4.starts[i] < builder.v4.starts[i - 1]) {
      v4Sorted = false;
      break;
    }
  }
  if (v4Sorted) {
    v4Starts.set(builder.v4.starts);
    v4Ends.set(builder.v4.ends);
  } else {
    const order = new Int32Array(v4Count);
    for (let i = 0; i < v4Count; i += 1) order[i] = i;
    order.sort((a, b) => builder.v4.starts[a] - builder.v4.starts[b]);
    const sortedPayloads = new Array<string>(v4Count);
    for (let i = 0; i < v4Count; i += 1) {
      const idx = order[i];
      v4Starts[i] = builder.v4.starts[idx];
      v4Ends[i] = builder.v4.ends[idx];
      sortedPayloads[i] = v4Payloads[idx];
    }
    v4Payloads = sortedPayloads;
  }

  const v6Count = builder.v6.payloads.length;
  const rawBounds = builder.v6.bounds;
  const v6Bounds = new Uint32Array(v6Count * 8);
  let v6Payloads = builder.v6.payloads;
  let v6Sorted = true;
  for (let i = 1; i < v6Count; i += 1) {
    const prev = (i - 1) * 8;
    const curr = i * 8;
    if (
      compareV6Words(
        rawBounds[curr], rawBounds[curr + 1], rawBounds[curr + 2], rawBounds[curr + 3],
        rawBounds[prev], rawBounds[prev + 1], rawBounds[prev + 2], rawBounds[prev + 3],
      ) < 0
    ) {
      v6Sorted = false;
      break;
    }
  }
  if (v6Sorted) {
    v6Bounds.set(rawBounds);
  } else {
    const order = new Int32Array(v6Count);
    for (let i = 0; i < v6Count; i += 1) order[i] = i;
    order.sort((a, b) => {
      const ao = a * 8;
      const bo = b * 8;
      return compareV6Words(
        rawBounds[ao], rawBounds[ao + 1], rawBounds[ao + 2], rawBounds[ao + 3],
        rawBounds[bo], rawBounds[bo + 1], rawBounds[bo + 2], rawBounds[bo + 3],
      );
    });
    const sortedPayloads = new Array<string>(v6Count);
    for (let i = 0; i < v6Count; i += 1) {
      const src = order[i] * 8;
      const dst = i * 8;
      v6Bounds[dst] = rawBounds[src];
      v6Bounds[dst + 1] = rawBounds[src + 1];
      v6Bounds[dst + 2] = rawBounds[src + 2];
      v6Bounds[dst + 3] = rawBounds[src + 3];
      v6Bounds[dst + 4] = rawBounds[src + 4];
      v6Bounds[dst + 5] = rawBounds[src + 5];
      v6Bounds[dst + 6] = rawBounds[src + 6];
      v6Bounds[dst + 7] = rawBounds[src + 7];
      sortedPayloads[i] = v6Payloads[order[i]];
    }
    v6Payloads = sortedPayloads;
  }

  return { v4Starts, v4Ends, v4Payloads, v6Bounds, v6Payloads, size: builder.size };
}

function matchIntervalSetV4(set: IntervalSet, value: number): string | undefined {
  const starts = set.v4Starts;
  const ends = set.v4Ends;
  let low = 0;
  let high = starts.length - 1;

  while (low <= high) {
    const middle = (low + high) >>> 1;
    if (value < starts[middle]) {
      high = middle - 1;
    } else if (value > ends[middle]) {
      low = middle + 1;
    } else {
      return set.v4Payloads[middle];
    }
  }

  return undefined;
}

function matchIntervalSetV6(
  set: IntervalSet,
  w0: number,
  w1: number,
  w2: number,
  w3: number,
): string | undefined {
  const bounds = set.v6Bounds;
  let low = 0;
  let high = set.v6Payloads.length - 1;

  while (low <= high) {
    const middle = (low + high) >>> 1;
    const offset = middle * 8;
    if (compareV6Words(w0, w1, w2, w3, bounds[offset], bounds[offset + 1], bounds[offset + 2], bounds[offset + 3]) < 0) {
      high = middle - 1;
    } else if (compareV6Words(w0, w1, w2, w3, bounds[offset + 4], bounds[offset + 5], bounds[offset + 6], bounds[offset + 7]) > 0) {
      low = middle + 1;
    } else {
      return set.v6Payloads[middle];
    }
  }

  return undefined;
}

// ---------------------------------------------------------------------------
// Bundled CSV loading
// ---------------------------------------------------------------------------

function getDefaultDataDir(): string {
  // Walk up from the module (src/server/ in development, dist/ when packaged)
  // to the package root containing the bundled data/ directory.
  let dir = path.dirname(fileURLToPath(import.meta.url));

  for (let depth = 0; depth < 4; depth += 1) {
    const candidate = path.join(dir, "data");
    if (fs.existsSync(path.join(candidate, "datacenter_ip_ranges.csv"))) {
      return candidate;
    }
    dir = path.dirname(dir);
  }

  return path.resolve(path.dirname(fileURLToPath(import.meta.url)), "../data");
}

function readDataFile(dataDir: string, filename: string): string {
  try {
    return fs.readFileSync(path.join(dataDir, filename), "utf-8");
  } catch {
    return "";
  }
}

function eachDataLine(
  content: string,
  visit: (content: string, start: number, end: number) => void,
): void {
  const length = content.length;
  let lineStart = 0;

  while (lineStart < length) {
    let lineEnd = content.indexOf("\n", lineStart);
    if (lineEnd === -1) {
      lineEnd = length;
    }

    let start = lineStart;
    let end = lineEnd;
    while (start < end && content.charCodeAt(start) <= 32) start += 1;
    while (end > start && content.charCodeAt(end - 1) <= 32) end -= 1;

    if (start < end && content.charCodeAt(start) !== 35) {
      visit(content, start, end);
    }

    lineStart = lineEnd + 1;
  }
}

function trimSlice(content: string, start: number, end: number): string {
  while (start < end && content.charCodeAt(start) <= 32) start += 1;
  while (end > start && content.charCodeAt(end - 1) <= 32) end -= 1;
  return content.slice(start, end);
}

/** Bare IPs, optionally annotated (`1.2.3.4  # TH AS23969 provider`) */
function loadAbuseIps(content: string): { v4: Set<number>; v6: Set<bigint>; size: number } {
  const v4 = new Set<number>();
  const v6 = new Set<bigint>();

  eachDataLine(content, (text, start, end) => {
    let tokenEnd = start;
    while (tokenEnd < end) {
      const code = text.charCodeAt(tokenEnd);
      if (code <= 32 || code === 35) {
        break;
      }
      tokenEnd += 1;
    }
    const kind = parseIpIntoScratch(text, start, tokenEnd);
    if (kind === 4) {
      v4.add(parsedV4Value);
    } else if (kind === 6) {
      v6.add(
        v6WordsToBigInt(
          parsedV6Words[0],
          parsedV6Words[1],
          parsedV6Words[2],
          parsedV6Words[3],
        ),
      );
    }
  });

  return { v4, v6, size: v4.size + v6.size };
}

/** Inclusive `start,end,provider` ranges, ignoring any trailing columns. */
function loadDatacenterRanges(content: string): IntervalSet {
  const set = createIntervalSetBuilder();

  eachDataLine(content, (text, start, end) => {
    const firstComma = findChar(text, 44, start, end);
    if (firstComma === -1) {
      return;
    }
    const secondComma = findChar(text, 44, firstComma + 1, end);
    const rangeEnd = secondComma === -1 ? end : secondComma;
    let provider = "unknown";
    if (secondComma !== -1) {
      const thirdComma = findChar(text, 44, secondComma + 1, end);
      const providerEnd = thirdComma === -1 ? end : thirdComma;
      provider = trimSlice(text, secondComma + 1, providerEnd);
    }
    addRangeSlice(set, text, start, firstComma, firstComma + 1, rangeEnd, provider);
  });

  return finalizeIntervalSet(set);
}

/** `cidr,country` rows from Apple's egress-ip-ranges.csv (IPv4 and IPv6) */
function loadIcloudRelayRanges(content: string): IntervalSet {
  const set = createIntervalSetBuilder();

  eachDataLine(content, (text, start, end) => {
    const firstComma = findChar(text, 44, start, end);
    const cidrEnd = firstComma === -1 ? end : firstComma;
    let country = "";
    if (firstComma !== -1) {
      const secondComma = findChar(text, 44, firstComma + 1, end);
      const countryEnd = secondComma === -1 ? end : secondComma;
      country = trimSlice(text, firstComma + 1, countryEnd);
    }
    addCidrSlice(set, text, start, cidrEnd, country);
  });

  return finalizeIntervalSet(set);
}

/**
 * Builds a blocklist matcher from the CSVs in `dataDir` (defaults to the
 * package's bundled `data/`). Parsing happens once here; `check` calls are
 * then O(log n) binary searches. Prefer {@link getIpListChecker}, which caches
 * the parsed lists per data directory.
 */
export function createIpListChecker(dataDir = getDefaultDataDir()): IpListChecker {
  const abuseIps = loadAbuseIps(readDataFile(dataDir, "abuse_ip_db_30d_ips.csv"));
  // The sources can overlap. Keep each binary search on disjoint ranges and
  // prefer the current routing data over the archived IPv4 snapshot.
  const asnRanges = loadDatacenterRanges(readDataFile(dataDir, "datacenter_asn_ranges.csv"));
  const datacenterRanges = loadDatacenterRanges(
    readDataFile(dataDir, "datacenter_ip_ranges.csv"),
  );
  const datacenterRangeCount = asnRanges.size + datacenterRanges.size;
  const icloudRelayRanges = loadIcloudRelayRanges(
    readDataFile(dataDir, "icloud_private_relay_ip_ranges.csv"),
  );

  if (abuseIps.size + datacenterRangeCount + icloudRelayRanges.size === 0) {
    // One-time warning so it doesn't spam on every request if misconfigured.
    if (!warnedAboutMissingData.has(dataDir)) {
      warnedAboutMissingData.add(dataDir);
      process.emitWarning(
        `bot-signal: no IP list data found in ${dataDir} — ` +
          "abuse/datacenter/iCloud relay checks will match nothing",
      );
    }
  }

  return {
    stats: {
      abuseIpCount: abuseIps.size,
      datacenterRangeCount,
      icloudRelayRangeCount: icloudRelayRanges.size,
    },
    check(ip: string): IpListMatchResult {
      const kind = parseIpIntoScratch(ip, 0, ip.length);

      if (kind === 0) {
        return {
          isDatacenterIp: false,
          isAbuseListedIp: false,
          isIcloudPrivateRelay: false,
        };
      }

      if (kind === 4) {
        const v4 = parsedV4Value;
        const datacenterProvider =
          matchIntervalSetV4(asnRanges, v4) ?? matchIntervalSetV4(datacenterRanges, v4);
        const icloudRelayCountry = matchIntervalSetV4(icloudRelayRanges, v4);

        return {
          isDatacenterIp: datacenterProvider !== undefined,
          isAbuseListedIp: abuseIps.v4.has(v4),
          isIcloudPrivateRelay: icloudRelayCountry !== undefined,
          datacenterProvider,
          icloudRelayCountry: icloudRelayCountry || undefined,
        };
      }

      const w0 = parsedV6Words[0];
      const w1 = parsedV6Words[1];
      const w2 = parsedV6Words[2];
      const w3 = parsedV6Words[3];
      const datacenterProvider =
        matchIntervalSetV6(asnRanges, w0, w1, w2, w3) ??
        matchIntervalSetV6(datacenterRanges, w0, w1, w2, w3);
      const icloudRelayCountry = matchIntervalSetV6(icloudRelayRanges, w0, w1, w2, w3);

      return {
        isDatacenterIp: datacenterProvider !== undefined,
        isAbuseListedIp: abuseIps.v6.has(v6WordsToBigInt(w0, w1, w2, w3)),
        isIcloudPrivateRelay: icloudRelayCountry !== undefined,
        datacenterProvider,
        icloudRelayCountry: icloudRelayCountry || undefined,
      };
    },
  };
}

let cachedChecker: IpListChecker | undefined;
let cachedDataDir: string | undefined;

/**
 * Returns a cached {@link IpListChecker} for `dataDir`, creating it on first use.
 *
 * Note: Because of how ESM/CJS interop works, different module instances
 * (e.g. a mix of import vs require, or multiple copies of the package)
 * may each have their own cache. For most server apps this is fine.
 * Call `preloadIpLists()` early at boot.
 */
export function getIpListChecker(dataDir?: string): IpListChecker {
  const resolvedDataDir = dataDir ?? getDefaultDataDir();

  if (!cachedChecker || cachedDataDir !== resolvedDataDir) {
    cachedChecker = createIpListChecker(resolvedDataDir);
    cachedDataDir = resolvedDataDir;
  }

  return cachedChecker;
}

/**
 * Eagerly parses the bundled IP lists into the shared cache so the first
 * request-time check doesn't pay the one-off parse cost for the full bundled
 * data. Call once at server boot. Returns the loaded entry counts.
 *
 * See {@link getIpListChecker} for notes on module caching across ESM/CJS.
 */
export function preloadIpLists(dataDir?: string): IpListChecker["stats"] {
  return getIpListChecker(dataDir).stats;
}

/**
 * Clears the cached checker — used by tests that swap data directories.
 * @internal
 */
export function resetIpListCheckerCache(): void {
  cachedChecker = undefined;
  cachedDataDir = undefined;
  warnedAboutMissingData.clear();
}

/**
 * Absolute path of the package's bundled `data/` directory.
 * @internal
 */
export function getDefaultIpDataDir(): string {
  return getDefaultDataDir();
}
