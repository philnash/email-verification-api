import { isIP } from "node:net";
import { ResolvedAddressesSchema, type ResolvedAddress } from "./schemas.js";

type AddressValidation =
  { ok: true; value: readonly ResolvedAddress[] } | { ok: false };

const IPV6_BITS = 128n;
const IPV4_MASK = 0xffff_ffffn;
// ::ffff:0:0/96
const IPV4_MAPPED_NETWORK = 0x0000_0000_0000_0000_0000_ffff_0000_0000n;
// 64:ff9b::/96
const NAT64_WELL_KNOWN_NETWORK = 0x0064_ff9b_0000_0000_0000_0000_0000_0000n;
// 2000::/3
const GLOBAL_UNICAST_NETWORK = 0x2000_0000_0000_0000_0000_0000_0000_0000n;
// 2001::/23
const IETF_PROTOCOL_ASSIGNMENTS = 0x2001_0000_0000_0000_0000_0000_0000_0000n;
// 2001:db8::/32
const DOCUMENTATION_NETWORK = 0x2001_0db8_0000_0000_0000_0000_0000_0000n;
// 2002::/16
const SIX_TO_FOUR_NETWORK = 0x2002_0000_0000_0000_0000_0000_0000_0000n;
// 3fff::/20
const DOCUMENTATION_V2_NETWORK = 0x3fff_0000_0000_0000_0000_0000_0000_0000n;

export function isSafeNetworkHostname(hostname: string): boolean {
  const withoutBrackets =
    hostname.startsWith("[") && hostname.endsWith("]")
      ? hostname.slice(1, -1)
      : hostname;
  const normalized = withoutBrackets.endsWith(".")
    ? withoutBrackets.slice(0, -1).toLowerCase()
    : withoutBrackets.toLowerCase();

  if (isIP(normalized) !== 0 || !normalized.includes(".")) return false;
  if (
    normalized.endsWith(".localhost") ||
    normalized.endsWith(".local") ||
    normalized === "home.arpa" ||
    normalized.endsWith(".home.arpa")
  ) {
    return false;
  }
  return true;
}

export function validateResolvedAddresses(value: unknown): AddressValidation {
  let parsed: ReturnType<typeof ResolvedAddressesSchema.safeParse>;
  try {
    parsed = ResolvedAddressesSchema.safeParse(value);
  } catch {
    return { ok: false };
  }
  if (!parsed.success) return { ok: false };

  const unique = new Map<string, ResolvedAddress>();
  for (const resolvedAddress of parsed.data) {
    const key = globallyReachableAddressKey(resolvedAddress);
    if (key === undefined) return { ok: false };
    unique.set(key, resolvedAddress);
  }
  return { ok: true, value: [...unique.values()] };
}

function globallyReachableAddressKey(
  resolvedAddress: ResolvedAddress,
): string | undefined {
  if (isIP(resolvedAddress.address) !== resolvedAddress.family)
    return undefined;
  if (resolvedAddress.family === 4) {
    const address = parseIpv4(resolvedAddress.address);
    if (!isGlobalIpv4(address)) return undefined;
    return `4:${address.toString(16)}`;
  }

  const address = parseIpv6(resolvedAddress.address);
  if (address === undefined || !isGlobalIpv6(address)) return undefined;
  return `6:${address.toString(16)}`;
}

// Callers reach these parsers only after node:net.isIP() validates the full address.
function parseIpv4(address: string): number {
  return address
    .split(".")
    .reduce((result, octet) => result * 256 + Number(octet), 0);
}

function isGlobalIpv4(value: number): boolean {
  const first = Math.floor(value / 0x1_00_00_00);
  const second = Math.floor(value / 0x1_00_00) % 256;
  const third = Math.floor(value / 0x1_00) % 256;
  const fourth = value % 256;

  return !(
    first === 0 ||
    first === 10 ||
    (first === 100 && second >= 64 && second <= 127) ||
    first === 127 ||
    (first === 169 && second === 254) ||
    (first === 172 && second >= 16 && second <= 31) ||
    (first === 192 &&
      second === 0 &&
      third === 0 &&
      fourth !== 9 &&
      fourth !== 10) ||
    (first === 192 && second === 0 && third === 2) ||
    (first === 192 && second === 88 && third === 99) ||
    (first === 192 && second === 168) ||
    (first === 198 && (second === 18 || second === 19)) ||
    (first === 198 && second === 51 && third === 100) ||
    (first === 203 && second === 0 && third === 113) ||
    first >= 224
  );
}

function parseIpv6(address: string): bigint | undefined {
  if (address.includes("%")) return undefined;
  let normalized = address;
  const finalColon = normalized.lastIndexOf(":");
  const finalPart = normalized.slice(finalColon + 1);
  if (finalPart.includes(".")) {
    const ipv4 = parseIpv4(finalPart);
    const high = Math.floor(ipv4 / 0x1_00_00);
    const low = ipv4 % 0x1_00_00;
    normalized = `${normalized.slice(0, finalColon + 1)}${high.toString(16)}:${low.toString(16)}`;
  }

  const compressionIndex = normalized.indexOf("::");
  let groups: number[];
  if (compressionIndex === -1) {
    groups = splitIpv6Half(normalized);
  } else {
    const left = splitIpv6Half(normalized.slice(0, compressionIndex));
    const right = splitIpv6Half(normalized.slice(compressionIndex + 2));
    groups = [
      ...left,
      ...Array.from({ length: 8 - left.length - right.length }, () => 0),
      ...right,
    ];
  }

  let result = 0n;
  for (const group of groups) result = (result << 16n) | BigInt(group);
  return result;
}

function splitIpv6Half(value: string): number[] {
  if (value === "") return [];
  return value.split(":").map((group) => Number.parseInt(group, 16));
}

function isGlobalIpv6(address: bigint): boolean {
  if (inIpv6Range(address, IPV4_MAPPED_NETWORK, 96)) {
    return isGlobalIpv4(Number(address & IPV4_MASK));
  }
  if (inIpv6Range(address, NAT64_WELL_KNOWN_NETWORK, 96)) {
    return isGlobalIpv4(Number(address & IPV4_MASK));
  }

  if (!inIpv6Range(address, GLOBAL_UNICAST_NETWORK, 3)) return false;
  return !(
    inIpv6Range(address, IETF_PROTOCOL_ASSIGNMENTS, 23) ||
    inIpv6Range(address, DOCUMENTATION_NETWORK, 32) ||
    inIpv6Range(address, SIX_TO_FOUR_NETWORK, 16) ||
    inIpv6Range(address, DOCUMENTATION_V2_NETWORK, 20)
  );
}

function inIpv6Range(
  address: bigint,
  network: bigint,
  prefixLength: number,
): boolean {
  const shift = IPV6_BITS - BigInt(prefixLength);
  return address >> shift === network >> shift;
}
