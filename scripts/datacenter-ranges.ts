import { createInterface } from "node:readline";
import type { Readable } from "node:stream";
import { pipeline } from "node:stream/promises";
import { createGunzip } from "node:zlib";
import { parseIp, type ParsedIp } from "../src/server/ipLists.js";

// Select hosting networks explicitly. Organization-name matches can also pick up
// residential ISPs, VPNs and privacy relays operated by the same company.
const HOSTING_ASNS: Record<number, string | undefined> = {
  37963: "Alibaba Cloud",
  45102: "Alibaba Cloud",
  8987: "Amazon AWS",
  14618: "Amazon AWS",
  16509: "Amazon AWS",
  36352: "ColoCrossing",
  14061: "DigitalOcean",
  26496: "GoDaddy.com Inc",
  396982: "Google Cloud",
  24940: "Hetzner Online AG",
  55990: "Huawei Cloud",
  136907: "Huawei Cloud",
  36351: "IBM Cloud",
  8560: "IONOS",
  7203: "Leaseweb",
  60781: "Leaseweb",
  395954: "Leaseweb",
  63949: "Linode",
  32244: "Liquid Web",
  8075: "Microsoft Azure",
  31898: "Oracle Cloud",
  16276: "OVH",
  19994: "Rackspace",
  45090: "Tencent Cloud",
  132203: "Tencent Cloud",
  133478: "Tencent Cloud",
  20473: "Vultr",
};

async function selectRanges(lines: AsyncIterable<string>): Promise<string[]> {
  const rows: string[] = [];
  const lastEnd: Record<ParsedIp["kind"], number | bigint> = { ipv4: -1, ipv6: -1n };

  for await (const line of lines) {
    const [first, last, asn] = line.split("\t", 3);
    const provider = HOSTING_ASNS[Number(asn)];
    if (!provider) continue;

    // IPtoASN emits sorted, inclusive ranges. Overlaps break binary search.
    const start = parseIp(first);
    const end = parseIp(last);
    if (
      !start || !end || start.kind !== end.kind ||
      start.value > end.value || start.value <= lastEnd[start.kind]
    ) {
      throw new Error(`Invalid or overlapping IPtoASN range: ${first} to ${last}`);
    }
    lastEnd[start.kind] = end.value;
    rows.push(`${first},${last},${provider}`);
  }

  if (lastEnd.ipv4 < 0 || lastEnd.ipv6 < 0) {
    throw new Error("Expected both IPv4 and IPv6 hosting ranges from IPtoASN");
  }
  return rows;
}

/** Stream the combined TSV so only the selected ranges stay in memory. */
export async function readDatacenterRanges(source: Readable): Promise<string[]> {
  const unzip = createGunzip();
  const lines = createInterface({ input: unzip, crlfDelay: Infinity });
  const [rows] = await Promise.all([selectRanges(lines), pipeline(source, unzip)]);
  return rows;
}
