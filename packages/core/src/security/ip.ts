import ipaddr from "ipaddr.js";
import type { DnsClient } from "../network/doh_dns";

export const NON_PUBLIC_IPV4_RANGES = new Set([
	"unspecified",
	"broadcast",
	"multicast",
	"linkLocal",
	"loopback",
	"carrierGradeNat",
	"private",
	"reserved",
	"benchmarking",
	"amt",
	"as112",
	"as112v6",
	"ietfProtocolAssignments",
]);

const NON_PUBLIC_IPV6_RANGES = new Set([
	"unspecified",
	"linkLocal",
	"multicast",
	"loopback",
	"uniqueLocal",
	"ipv4Mapped",
	"rfc6145",
	"rfc6052",
	"6to4",
	"teredo",
	"reserved",
	"benchmarking",
	"amt",
	"as112v6",
	"deprecated",
	"orchid2",
	"droneRemoteIdProtocolEntityTags",
]);

/** Pure JS replacement for `node:net`'s `isIP(value)` returning `0 | 4 | 6`. */
export function isIp(value: string): 0 | 4 | 6 {
	if (!value || !ipaddr.isValid(value)) return 0;
	const parsed = ipaddr.parse(value);
	return parsed.kind() === "ipv4" ? 4 : 6;
}

/**
 * Returns `true` strictly for globally routable unicast IPv4/IPv6 addresses.
 * Unwraps IPv4-mapped IPv6 (`::ffff:127.0.0.1`) so SSRF bypasses are rejected.
 */
export function isPublicIp(value: string): boolean {
	if (!value || !ipaddr.isValid(value)) return false;
	let parsed = ipaddr.parse(value);
	if (parsed.kind() === "ipv6" && (parsed as ipaddr.IPv6).isIPv4MappedAddress()) {
		parsed = (parsed as ipaddr.IPv6).toIPv4Address();
	}
	if (parsed.kind() === "ipv4") {
		return !NON_PUBLIC_IPV4_RANGES.has(parsed.range()) && parsed.range() === "unicast";
	}
	return !NON_PUBLIC_IPV6_RANGES.has(parsed.range()) && parsed.range() === "unicast";
}

/**
 * Resolves `host` via DoH and verifies every returned IP address is globally routable.
 * Throws if `host` is a non-public literal IP, resolves to zero addresses, or resolves to any private/reserved IP.
 */
export async function assertPublicDnsHost(host: string, dns: DnsClient): Promise<string[]> {
	const trimmed = host.trim().replace(/^\[|\]$/g, "");
	if (!trimmed) {
		throw new Error("Host must be non-empty.");
	}
	if (isIp(trimmed) !== 0) {
		if (!isPublicIp(trimmed)) {
			throw new Error(`Refusing non-public IP address: ${trimmed}`);
		}
		return [trimmed];
	}

	const records = await dns.lookupAll(trimmed);
	if (records.length === 0) {
		throw new Error(`DNS returned no addresses for host: ${trimmed}`);
	}
	for (const rec of records) {
		if (!isPublicIp(rec.address)) {
			throw new Error(`Refusing non-public IP ${rec.address} resolved for host ${trimmed}`);
		}
	}
	return records.map((r) => r.address);
}
