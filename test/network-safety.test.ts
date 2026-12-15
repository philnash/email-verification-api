import assert from "node:assert/strict";
import { isIP } from "node:net";
import { it } from "node:test";
import fc from "fast-check";
import { propertyParameters } from "./helpers/property-testing.js";
import {
  isSafeNetworkHostname,
  validateResolvedAddresses,
} from "../src/network-safety.js";

function assertAddress(address: string, family: 4 | 6, allowed: boolean) {
  const result = validateResolvedAddresses([{ address, family }]);
  assert.equal(result.ok, allowed, `${address}/${String(family)}`);
  if (allowed) {
    assert.equal(result.ok, true);
    assert.deepEqual(result.value, [{ address, family }]);
  } else {
    assert.deepEqual(result, { ok: false });
  }
}

void it("normalizes hostname brackets, case and trailing dots before policy checks", () => {
  for (const hostname of [
    "example.com",
    "EXAMPLE.COM.",
    "local.example",
    "localhost.example",
    "home.arpa.example",
    "notlocal.example",
    "notlocalhost.example",
    "nothome.arpa",
    "[example.com]",
    "[8.8.8.8",
    "8.8.8.8]",
    "[127.0.0.1x",
    "x127.0.0.1]",
  ])
    assert.equal(isSafeNetworkHostname(hostname), true, hostname);
  for (const hostname of [
    "localhost",
    "auth.localhost",
    "local",
    "printer.local",
    "home.arpa",
    "router.home.arpa",
    "intranet",
    "127.0.0.1",
    "[::1]",
    "8.8.8.8",
    "[8.8.8.8]",
    "AUTH.LOCALHOST.",
    "PRINTER.LOCAL.",
    "HOME.ARPA.",
    "AUTH.LOCALHOST",
    "PRINTER.LOCAL",
    "HOME.ARPA",
    "intranet.",
  ])
    assert.equal(isSafeNetworkHostname(hostname), false, hostname);
});

void it("enforces every IPv4 blocked range at its endpoints and adjacent addresses", () => {
  const ranges: readonly (readonly [
    string | undefined,
    string,
    string,
    string | undefined,
  ])[] = [
    [undefined, "0.0.0.0", "0.255.255.255", "1.0.0.0"],
    ["9.255.255.255", "10.0.0.0", "10.255.255.255", "11.0.0.0"],
    ["100.63.255.255", "100.64.0.0", "100.127.255.255", "100.128.0.0"],
    ["126.255.255.255", "127.0.0.0", "127.255.255.255", "128.0.0.0"],
    ["169.253.255.255", "169.254.0.0", "169.254.255.255", "169.255.0.0"],
    ["172.15.255.255", "172.16.0.0", "172.31.255.255", "172.32.0.0"],
    ["191.255.255.255", "192.0.0.0", "192.0.0.255", "192.0.1.0"],
    ["192.0.1.255", "192.0.2.0", "192.0.2.255", "192.0.3.0"],
    ["192.88.98.255", "192.88.99.0", "192.88.99.255", "192.88.100.0"],
    ["192.167.255.255", "192.168.0.0", "192.168.255.255", "192.169.0.0"],
    ["198.17.255.255", "198.18.0.0", "198.19.255.255", "198.20.0.0"],
    ["198.51.99.255", "198.51.100.0", "198.51.100.255", "198.51.101.0"],
    ["203.0.112.255", "203.0.113.0", "203.0.113.255", "203.0.114.0"],
    ["223.255.255.255", "224.0.0.0", "239.255.255.255", undefined],
    [undefined, "240.0.0.0", "255.255.255.255", undefined],
  ];
  for (const [before, first, last, after] of ranges) {
    if (before !== undefined) assertAddress(before, 4, true);
    assertAddress(first, 4, false);
    assertAddress(last, 4, false);
    if (after !== undefined) assertAddress(after, 4, true);
  }
  for (const address of ["192.0.0.8", "192.0.0.11"])
    assertAddress(address, 4, false);
  for (const address of ["192.0.0.9", "192.0.0.10"])
    assertAddress(address, 4, true);
});

void it("allows near misses for each component of a compound IPv4 range", () => {
  for (const address of [
    "99.64.0.1",
    "101.127.0.1",
    "168.254.0.1",
    "170.254.0.1",
    "171.16.0.1",
    "173.31.0.1",
    "191.0.0.1",
    "192.1.0.1",
    "192.0.1.1",
    "191.0.2.1",
    "192.1.2.1",
    "191.88.99.1",
    "192.87.99.1",
    "191.168.0.1",
    "197.18.0.1",
    "197.19.0.1",
    "197.51.100.1",
    "198.50.100.1",
    "202.0.113.1",
    "203.1.113.1",
  ])
    assertAddress(address, 4, true);
});

void it("rejects malformed IPv4 spellings and mismatched families", () => {
  for (const address of [
    "8.8.8",
    "8.8.8.8.8",
    "8..8.8",
    "+8.8.8.8",
    "8.8.8.1.5",
    "8.8.8.5e-1",
    "8.8.8.a",
    "8.8.8.0x8",
    "8.8.8.-1",
    "8.8.8.256",
    "08.8.8.8",
    "8.8.8.8 ",
    "8.8.8.8e0",
    "-1",
  ])
    assertAddress(address, 4, false);
  assertAddress("8.8.8.8", 6, false);
  assertAddress("2001:4860:4860::8888", 4, false);
});

void it("enforces IPv6 policy range endpoints and neighbors", () => {
  const cases: readonly (readonly [string, boolean])[] = [
    ["::", false],
    ["::1", false],
    ["fe80::1", false],
    ["fc00::1", false],
    ["ff00::1", false],
    ["1fff:ffff:ffff:ffff:ffff:ffff:ffff:ffff", false],
    ["2000::", true],
    ["2000:ffff:ffff:ffff:ffff:ffff:ffff:ffff", true],
    ["2001::", false],
    ["2001:1ff:ffff:ffff:ffff:ffff:ffff:ffff", false],
    ["2001:200::", true],
    ["2001:db7:ffff:ffff:ffff:ffff:ffff:ffff", true],
    ["2001:db8::", false],
    ["2001:db8::1", false],
    ["2001:db8:ffff:ffff:ffff:ffff:ffff:ffff", false],
    ["2001:db9::", true],
    ["2001:ffff:ffff:ffff:ffff:ffff:ffff:ffff", true],
    ["2002::", false],
    ["2002::1", false],
    ["2002:ffff:ffff:ffff:ffff:ffff:ffff:ffff", false],
    ["2003::", true],
    ["3ffe:ffff:ffff:ffff:ffff:ffff:ffff:ffff", true],
    ["3fff::", false],
    ["3fff::1", false],
    ["3fff:fff:ffff:ffff:ffff:ffff:ffff:ffff", false],
    ["3fff:1000::", true],
    ["3fff:ffff:ffff:ffff:ffff:ffff:ffff:ffff", true],
    ["4000::", false],
    ["::fffe:ffff:ffff", false],
    ["::ffff:0:0", false],
    ["::ffff:ffff:ffff", false],
    ["::1:0:0:0", false],
    ["64:ff9a:ffff:ffff:ffff:ffff:ffff:ffff", false],
    ["64:ff9b::", false],
    ["64:ff9b::ffff:ffff", false],
    ["64:ff9b::1:0:0", false],
  ];
  for (const [address, allowed] of cases) assertAddress(address, 6, allowed);
});

const octet = fc.integer({ min: 0, max: 255 });

void it("applies IPv4 policy to equivalent mapped and NAT64 spellings", () => {
  fc.assert(
    fc.property(fc.tuple(octet, octet, octet, octet), (parts) => {
      const address = parts.join(".");
      const allowed = validateResolvedAddresses([{ address, family: 4 }]).ok;
      const high = (parts[0] * 256 + parts[1]).toString(16);
      const low = (parts[2] * 256 + parts[3]).toString(16);
      for (const prefix of ["::ffff:", "64:ff9b::"]) {
        const last = {
          address: `${prefix}${high}:${low}`.toUpperCase(),
          family: 6,
        };
        const result = validateResolvedAddresses([
          { address: `${prefix}${address}`, family: 6 },
          last,
        ]);
        assert.deepEqual(
          result,
          allowed ? { ok: true, value: [last] } : { ok: false },
        );
      }
    }),
    {
      ...propertyParameters,
      examples: [
        [[8, 8, 8, 8]],
        [[192, 0, 0, 9]],
        [[192, 0, 0, 10]],
        [[203, 1, 113, 1]],
        [[0, 0, 0, 0]],
        [[10, 0, 0, 1]],
        [[100, 64, 0, 1]],
        [[127, 0, 0, 1]],
        [[169, 254, 0, 1]],
        [[172, 16, 0, 1]],
        [[192, 0, 0, 8]],
        [[192, 0, 0, 11]],
        [[192, 0, 2, 1]],
        [[192, 88, 99, 1]],
        [[192, 168, 0, 1]],
        [[198, 18, 0, 1]],
        [[198, 19, 0, 1]],
        [[198, 51, 100, 1]],
        [[203, 0, 113, 1]],
        [[224, 0, 0, 1]],
      ],
    },
  );
});

void it("rejects malformed IPv6 spellings and independently rejects accepted zone IDs", () => {
  for (const address of [
    "2001::4860::1",
    "2001:4860:0:0:0:0:1",
    "2001:4860:0:0:0:0:0:0:1",
    "2001:4860::0:0:0:0:0:1",
    "2001:4860:::1",
    ":2001:4860:0:0:0:0:0:1",
    "2001:4860:0:0:0:0:0:1:",
    "2001:4860::00001",
    "2001:4860::xyz",
    "2001:4860::8.8.8.256",
    "[2001:4860::1]",
  ])
    assertAddress(address, 6, false);
  for (const address of ["2001:4860::8888%eth0", "2001:4860::8888%1"]) {
    assert.equal(
      isIP(address),
      6,
      "Node accepts zone IDs before the policy rejects them",
    );
    assertAddress(address, 6, false);
  }
});

void it("contains schema and hostile getter failures", () => {
  for (const value of [
    undefined,
    null,
    {},
    "8.8.8.8",
    [],
    [{}],
    [null],
    [{ address: "", family: 4 }],
    [{ address: 42, family: 4 }],
    [{ address: "8.8.8.8", family: 5 }],
    [{ address: "8.8.8.8", family: "4" }],
    [{ address: "8.8.8.8" }],
    [{ family: 4 }],
  ])
    assert.deepEqual(validateResolvedAddresses(value), { ok: false });
  for (const field of ["address", "family"]) {
    const record = Object.defineProperty(
      { address: "8.8.8.8", family: 4 },
      field,
      {
        get() {
          throw new Error("hostile getter");
        },
      },
    );
    assert.deepEqual(validateResolvedAddresses([record]), { ok: false });
  }
});

void it("accepts 1 and 20 records and rejects 21 before deduplication", () => {
  const record = { address: "8.8.8.8", family: 4 };
  for (const count of [1, 20])
    assert.deepEqual(
      validateResolvedAddresses(Array.from({ length: count }, () => record)),
      { ok: true, value: [record] },
    );
  assert.deepEqual(
    validateResolvedAddresses(Array.from({ length: 21 }, () => record)),
    { ok: false },
  );
});

void it("rejects a private address inserted anywhere in a safe list", () => {
  fc.assert(
    fc.property(
      fc.array(octet, { minLength: 1, maxLength: 19 }),
      fc.tuple(octet, octet, octet),
      fc.nat({ max: 19 }),
      fc.constantFrom(4, 6),
      (suffixes, privateParts, position, family) => {
        const safe = suffixes.map((suffix) => ({
          address: `8.8.8.${String(suffix)}`,
          family: 4,
        }));
        assert.equal(validateResolvedAddresses(safe).ok, true);
        const address = family === 4 ? `10.${privateParts.join(".")}` : "::1";
        safe.splice(position % (safe.length + 1), 0, { address, family });
        assert.deepEqual(validateResolvedAddresses(safe), { ok: false });
      },
    ),
    {
      ...propertyParameters,
      examples: [
        [[8], [0, 0, 1], 0, 6],
        [[8], [0, 0, 1], 1, 6],
      ],
    },
  );
});

void it("accepts equivalent global IPv6 spellings and retains the last record", () => {
  fc.assert(
    fc.property(
      fc.integer({ min: 0, max: 65535 }),
      fc.tuple(octet, octet, octet, octet),
      fc.boolean(),
      (group, parts, reverse) => {
        const high = (parts[0] * 256 + parts[1]).toString(16);
        const low = (parts[2] * 256 + parts[3]).toString(16);
        const prefix = `2606:${group.toString(16)}`;
        const spellings = [
          `${prefix}:0:0:0:0:${high}:${low}`,
          `${prefix}::${high}:${low}`.toUpperCase(),
          `${prefix}::${parts.join(".")}`,
        ];
        if (reverse) spellings.reverse();
        for (const address of spellings) assertAddress(address, 6, true);
        const records = spellings.map((address) => ({ address, family: 6 }));
        assert.deepEqual(validateResolvedAddresses(records), {
          ok: true,
          value: [records.at(-1)],
        });
      },
    ),
    propertyParameters,
  );
});

void it("preserves first key order and distinct IPv4 and IPv6 address keys", () => {
  const first = { address: "2001:4860:4860::8888", family: 6 };
  const last = { address: "2001:4860:4860:0:0:0:0:8888", family: 6 };
  const others = [
    { address: "1.11.1.1", family: 4 },
    { address: "11.1.1.1", family: 4 },
    { address: "8.8.8.8", family: 4 },
    { address: "::ffff:8.8.8.8", family: 6 },
    { address: "2606:4700:4700::1111", family: 6 },
  ];
  assert.deepEqual(validateResolvedAddresses([first, ...others, last]), {
    ok: true,
    value: [last, ...others],
  });
});
