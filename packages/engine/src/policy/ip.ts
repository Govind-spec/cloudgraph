export interface Cidr {
  bits: 32 | 128;
  network: bigint;
  prefix: number;
}

export function parseIp(text: string): { bits: 32 | 128; value: bigint } | null {
  if (text.includes(':')) return parseIpv6(text);
  const parts = text.split('.');
  if (parts.length !== 4) return null;
  let value = 0n;
  for (const part of parts) {
    if (!/^\d{1,3}$/.test(part) || Number(part) > 255) return null;
    value = (value << 8n) | BigInt(part);
  }
  return { bits: 32, value };
}

function parseIpv6(text: string): { bits: 128; value: bigint } | null {
  const halves = text.split('::');
  if (halves.length > 2) return null;
  const groups = (s: string | undefined): string[] => (s ? s.split(':') : []);
  const head = groups(halves[0]);
  const tail = groups(halves[1]);
  const missing = 8 - head.length - tail.length;
  if (halves.length === 1 ? missing !== 0 : missing < 1) return null;
  const all = [...head, ...Array<string>(halves.length === 2 ? missing : 0).fill('0'), ...tail];
  let value = 0n;
  for (const group of all) {
    if (!/^[0-9a-f]{1,4}$/i.test(group)) return null;
    value = (value << 16n) | BigInt(`0x${group}`);
  }
  return { bits: 128, value };
}

/** An address without a prefix length means that single address. */
export function parseCidr(text: string): Cidr | null {
  const [address = '', length] = text.trim().split('/');
  const ip = parseIp(address);
  if (!ip) return null;
  const prefix = length === undefined ? ip.bits : Number(length);
  if (!Number.isInteger(prefix) || prefix < 0 || prefix > ip.bits) return null;
  const shift = BigInt(ip.bits - prefix);
  return { bits: ip.bits, network: (ip.value >> shift) << shift, prefix };
}

export function containsIp(cidr: Cidr, address: string): boolean {
  const ip = parseIp(address);
  if (!ip || ip.bits !== cidr.bits) return false;
  const shift = BigInt(cidr.bits - cidr.prefix);
  return ip.value >> shift === cidr.network >> shift;
}

/**
 * The addresses at the edges of a block, on both sides. Blocks are intervals, so between them the edges of several
 * blocks include a member of every region those blocks can carve out, holes included.
 */
export function hostsOf(text: string): string[] {
  const cidr = parseCidr(text);
  if (!cidr) return [];
  const last = cidr.network + (1n << BigInt(cidr.bits - cidr.prefix)) - 1n;
  const first = last > cidr.network ? cidr.network + 1n : cidr.network;
  const end = (1n << BigInt(cidr.bits)) - 1n;
  const edges = [first, last, cidr.network - 1n, last + 1n].filter((a) => a >= 0n && a <= end);
  return [...new Set(edges.map((a) => format(a, cidr.bits)))];
}

function format(value: bigint, bits: 32 | 128): string {
  const size = bits === 32 ? 8n : 16n;
  const groups: string[] = [];
  for (let shift = BigInt(bits) - size; shift >= 0n; shift -= size) {
    groups.push(((value >> shift) & ((1n << size) - 1n)).toString(bits === 32 ? 10 : 16));
  }
  return groups.join(bits === 32 ? '.' : ':');
}
