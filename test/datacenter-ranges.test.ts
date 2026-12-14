import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { Readable } from "node:stream";
import { gzipSync } from "node:zlib";
import { describe, expect, it } from "vitest";
import { readDatacenterRanges } from "../scripts/datacenter-ranges.js";
import { createIpListChecker } from "../src/server/ipLists.js";

function readRows(...lines: string[]): Promise<string[]> {
  return readDatacenterRanges(Readable.from([gzipSync(lines.join("\n"))]));
}

const v4 = "192.0.2.16\t192.0.2.31\t55990\tCN\tHWCSNET";
const v6 = "2001:db8::10\t2001:db8::1f\t45090\tCN\tTENCENT-NET-AP";

describe("datacenter refresh", () => {
  it("matches selected ASNs, with the older range still available on both sides", async () => {
    const rows = await readRows(v4, "198.51.100.0\t198.51.100.255\t64512\tUS\tCloud ISP", v6);
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), "bot-signal-asn-"));
    try {
      fs.writeFileSync(path.join(dir, "datacenter_asn_ranges.csv"), rows.join("\n"));
      fs.writeFileSync(path.join(dir, "datacenter_ip_ranges.csv"), "192.0.2.0,192.0.2.255,Legacy\n");
      const checker = createIpListChecker(dir);
      expect(checker.check("192.0.2.15").datacenterProvider).toBe("Legacy");
      expect(checker.check("::ffff:192.0.2.16").datacenterProvider).toBe("Huawei Cloud");
      expect(checker.check("192.0.2.31").datacenterProvider).toBe("Huawei Cloud");
      expect(checker.check("192.0.2.32").datacenterProvider).toBe("Legacy");
      expect(checker.check("198.51.100.1").isDatacenterIp).toBe(false);
      expect(checker.check("2001:db8::10").datacenterProvider).toBe("Tencent Cloud");
      expect(checker.check("2001:db8::1f").isDatacenterIp).toBe(true);
      expect(checker.check("2001:db8::20").isDatacenterIp).toBe(false);
      expect(checker.stats.datacenterRangeCount).toBe(3);
    } finally {
      fs.rmSync(dir, { recursive: true });
    }
  });

  it.each([
    "invalid\t192.0.2.50\t55990",
    "192.0.2.32\t2001:db8::1\t55990",
    "192.0.2.50\t192.0.2.32\t55990",
    "192.0.2.31\t192.0.2.40\t45090",
  ])("rejects unsafe ranges before publishing: %s", async (row) => {
    await expect(readRows(v4, row, v6)).rejects.toThrow("Invalid or overlapping");
  });

  it("rejects a partial feed even when enough IPv4 rows remain", async () => {
    await expect(readRows(v4)).rejects.toThrow("both IPv4 and IPv6");
  });

  it("rejects truncated downloads", async () => {
    const partial = gzipSync(`${v4}\n${v6}\n`).subarray(0, -4);
    await expect(readDatacenterRanges(Readable.from([partial]))).rejects.toThrow();
  });
});
