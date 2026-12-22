import { clientAddress, type AppEnv, type Context, type Store } from "@emulators/core";
import { getOktaStore } from "./store.js";

/** An IPv4 or IPv6 address as a number, with its width in bits. */
function parseAddress(text: string): { bits: 32 | 128; value: bigint } | undefined {
  const address = text.trim().replace(/%.*$/, "");
  const v4 = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(address);
  if (v4) {
    const octets = v4.slice(1).map(Number);
    if (octets.some((octet) => octet > 255)) return undefined;
    return { bits: 32, value: octets.reduce((value, octet) => (value << 8n) | BigInt(octet), 0n) };
  }
  if (!address.includes(":")) return undefined;
  let groups = address;
  // A trailing dotted quad (`::ffff:192.0.2.1`) is the last two groups.
  const tail = /^(.*:)(\d+\.\d+\.\d+\.\d+)$/.exec(address);
  if (tail) {
    const embedded = parseAddress(tail[2]!);
    if (!embedded) return undefined;
    groups = `${tail[1]}${(embedded.value >> 16n).toString(16)}:${(embedded.value & 0xffffn).toString(16)}`;
  }
  const halves = groups.split("::");
  if (halves.length > 2) return undefined;
  const split = (half: string) => (half ? half.split(":") : []);
  const head = split(halves[0]!);
  const rest = halves.length === 2 ? split(halves[1]!) : [];
  const missing = 8 - head.length - rest.length;
  if (halves.length === 2 ? missing < 1 : missing !== 0) return undefined;
  const all = [...head, ...Array<string>(halves.length === 2 ? missing : 0).fill("0"), ...rest];
  if (all.some((group) => !/^[0-9a-f]{1,4}$/i.test(group))) return undefined;
  return { bits: 128, value: all.reduce((value, group) => (value << 16n) | BigInt(`0x${group}`), 0n) };
}

/** Whether an address is in a gateway entry: a `CIDR` block, or a `RANGE` of two addresses (or a single one). */
function gatewayContains(entry: unknown, address: { bits: number; value: bigint }): boolean {
  const value = (entry as { value?: unknown } | null)?.value;
  if (typeof value !== "string") return false;
  const type = (entry as { type?: unknown }).type;
  if (type === "CIDR") {
    const [network, prefixText] = value.split("/");
    const start = parseAddress(network ?? "");
    const prefix = prefixText === undefined ? start?.bits : Number(prefixText);
    if (!start || start.bits !== address.bits || prefix === undefined || !(prefix >= 0 && prefix <= start.bits))
      return false;
    const shift = BigInt(start.bits - prefix);
    return start.value >> shift === address.value >> shift;
  }
  if (type === "RANGE") {
    const [from, to = from] = value.split("-");
    const low = parseAddress(from ?? "");
    const high = parseAddress(to ?? "");
    if (!low || !high || low.bits !== address.bits || high.bits !== address.bits) return false;
    return low.value <= address.value && address.value <= high.value;
  }
  return false;
}

/**
 * The IP chain of a request, "the IP addresses of all the network hops between the originating request and Okta":
 * the addresses `X-Forwarded-For` lists, then the client address the listener recorded, which already is that
 * header's last address when a proxy on the loopback interface added it.
 */
export function ipChain(c: Context<AppEnv>): string[] {
  const last = clientAddress(c.req.raw);
  if (!last) return [];
  const forwarded = (c.req.header("X-Forwarded-For") ?? "")
    .split(",")
    .map((address) => address.trim().replace(/^::ffff:(\d+\.\d+\.\d+\.\d+)$/i, "$1"))
    .filter(Boolean);
  if (forwarded.at(-1) === last) forwarded.pop();
  return [...forwarded, last];
}

/** Whether an address is in a zone's `gateways` or `proxies` entries. */
export function addressListed(entries: unknown, address: string): boolean {
  const parsed = parseAddress(address);
  return Boolean(parsed && Array.isArray(entries) && entries.some((entry) => gatewayContains(entry, parsed)));
}

/**
 * The client address of a request's IP chain. Proxies of IP zones "are used to identify the client IP of a request"
 * (https://developer.okta.com/docs/api/openapi/okta-management/management/tag/NetworkZone/): the chain is "compared to
 * all proxy IPs defined in all IP zones for that org", from its right, and "this process repeats until an IP that
 * isn't a proxy is discovered" (https://help.okta.com/en-us/content/topics/security/network/about-dynamic-zones.htm).
 * An inactive zone trusts no proxy, as it holds no address; a chain of proxies only ends at its first address.
 */
export function clientIp(store: Store, chain: string[]): string | undefined {
  const proxies = getOktaStore(store)
    .zones.findBy("type", "IP")
    .filter((zone) => zone.status === "ACTIVE")
    .map((zone) => zone.fields.proxies);
  const trusted = (address: string) => proxies.some((entries) => addressListed(entries, address));
  let index = chain.length - 1;
  while (index > 0 && trusted(chain[index]!)) index--;
  return chain[index];
}
