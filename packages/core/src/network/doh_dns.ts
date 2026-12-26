import ipaddr from "ipaddr.js";

export interface MxRecord {
	priority: number;
	exchange: string;
}

export interface LookupAddress {
	address: string;
	family: 4 | 6;
}

export interface DnsClient {
	resolve4(hostname: string): Promise<string[]>;
	resolve6(hostname: string): Promise<string[]>;
	resolveNs(hostname: string): Promise<string[]>;
	resolveMx(hostname: string): Promise<MxRecord[]>;
	resolveTxt(hostname: string): Promise<string[]>;
	resolveCname(hostname: string): Promise<string[]>;
	reverse(ip: string): Promise<string[]>;
	lookupAll(hostname: string): Promise<LookupAddress[]>;
}

export class DnsLookupError extends Error {
	constructor(
		public readonly code: "ENOTFOUND" | "ENODATA" | "ESERVFAIL" | "EQUERY",
		message: string,
	) {
		super(message);
		this.name = "DnsLookupError";
	}
}

interface DohAnswer {
	name?: string;
	type: number;
	TTL?: number;
	data: string;
}

interface DohJsonResponse {
	Status: number;
	Answer?: DohAnswer[];
}

export interface DohDnsClientOptions {
	primaryUrl?: string;
	fallbackUrl?: string;
	fetchImpl?: typeof fetch;
	maxLruEntries?: number;
	minTtlSeconds?: number;
	maxTtlSeconds?: number;
	useEdgeCache?: boolean;
	now?: () => number;
}

const DEFAULT_PRIMARY_DOH = "https://cloudflare-dns.com/dns-query";
const DEFAULT_FALLBACK_DOH = "https://dns.google/resolve";

const DNS_TYPE_NUM: Record<string, number> = {
	A: 1,
	NS: 2,
	CNAME: 5,
	PTR: 12,
	MX: 15,
	TXT: 16,
	AAAA: 28,
};

function stripTrailingDot(value: string): string {
	return value.endsWith(".") ? value.slice(0, -1) : value;
}

function unquoteTxt(raw: string): string {
	const trimmed = raw.trim();
	if (trimmed.startsWith('"') && trimmed.endsWith('"') && trimmed.length >= 2) {
		return trimmed.slice(1, -1).replace(/"\s+"/g, "").replace(/\\"/g, '"');
	}
	return trimmed;
}

function ipToReverseArpa(ip: string): string {
	if (!ipaddr.isValid(ip)) {
		throw new DnsLookupError("EQUERY", `Invalid IP address for PTR lookup: ${ip}`);
	}
	const parsed = ipaddr.parse(ip);
	if (parsed.kind() === "ipv4") {
		return `${(parsed as ipaddr.IPv4).octets.slice().reverse().join(".")}.in-addr.arpa`;
	}
	const expanded = (parsed as ipaddr.IPv6)
		.toNormalizedString()
		.split(":")
		.map((part) => part.padStart(4, "0"))
		.join("");
	return `${expanded.split("").reverse().join(".")}.ip6.arpa`;
}

function getEdgeCache(): Cache | undefined {
	if (typeof caches !== "undefined" && "default" in caches) {
		return (caches as unknown as { default?: Cache }).default;
	}
	return undefined;
}

/**
 * Workers-native DNS-over-HTTPS client with FREE `caches.default` + bounded in-isolate LRU caching
 * (NEVER writes per-domain DNS lookups to KV!) and automatic `dns.google` transport fallback.
 */
export function createDohDnsClient(options: DohDnsClientOptions = {}): DnsClient {
	const primaryUrl = options.primaryUrl ?? DEFAULT_PRIMARY_DOH;
	const fallbackUrl = options.fallbackUrl ?? DEFAULT_FALLBACK_DOH;
	const fetchImpl = options.fetchImpl ?? fetch;
	const maxLruEntries = options.maxLruEntries ?? 500;
	const minTtlSeconds = options.minTtlSeconds ?? 60;
	const maxTtlSeconds = options.maxTtlSeconds ?? 3600;
	const useEdgeCache = options.useEdgeCache ?? true;
	const now = options.now ?? (() => Date.now());

	const lru = new Map<string, { expiresAt: number; payload: DohJsonResponse }>();

	function readLru(key: string): DohJsonResponse | undefined {
		const hit = lru.get(key);
		if (!hit) return undefined;
		if (hit.expiresAt <= now()) {
			lru.delete(key);
			return undefined;
		}
		// Refresh LRU order
		lru.delete(key);
		lru.set(key, hit);
		return hit.payload;
	}

	function writeLru(key: string, payload: DohJsonResponse, ttlSeconds: number): void {
		if (lru.size >= maxLruEntries) {
			const oldestKey = lru.keys().next().value;
			if (oldestKey !== undefined) lru.delete(oldestKey);
		}
		lru.set(key, { expiresAt: now() + ttlSeconds * 1000, payload });
	}

	async function fetchDohEndpoint(baseUrl: string, name: string, type: string): Promise<DohJsonResponse> {
		const url = new URL(baseUrl);
		url.searchParams.set("name", name);
		url.searchParams.set("type", type);
		const res = await fetchImpl(url.toString(), {
			method: "GET",
			headers: { Accept: "application/dns-json" },
		});
		if (!res.ok) {
			throw new Error(`DoH endpoint ${url.hostname} returned HTTP ${res.status}`);
		}
		return (await res.json()) as DohJsonResponse;
	}

	async function query(rawName: string, type: keyof typeof DNS_TYPE_NUM): Promise<DohAnswer[]> {
		const name = stripTrailingDot(rawName.trim().toLowerCase());
		if (!name) {
			throw new DnsLookupError("EQUERY", "DNS query hostname must be non-empty.");
		}

		const cacheKey = `${type}:${name}`;
		const lruHit = readLru(cacheKey);
		let payload = lruHit;

		const edgeCache = useEdgeCache ? getEdgeCache() : undefined;
		const edgeCacheUrl = `https://doh-cache.internal/${encodeURIComponent(type)}/${encodeURIComponent(name)}`;

		if (!payload && edgeCache) {
			const cachedRes = await edgeCache.match(edgeCacheUrl);
			if (cachedRes) {
				payload = (await cachedRes.json()) as DohJsonResponse;
				writeLru(cacheKey, payload, minTtlSeconds);
			}
		}

		if (!payload) {
			try {
				payload = await fetchDohEndpoint(primaryUrl, name, type);
			} catch {
				payload = await fetchDohEndpoint(fallbackUrl, name, type);
			}

			const rawTtls = (payload.Answer ?? [])
				.map((a) => a.TTL)
				.filter((ttl): ttl is number => typeof ttl === "number" && ttl > 0);
			const minAnswerTtl = rawTtls.length > 0 ? Math.min(...rawTtls) : minTtlSeconds;
			const clampedTtl = Math.max(minTtlSeconds, Math.min(maxTtlSeconds, minAnswerTtl));

			writeLru(cacheKey, payload, clampedTtl);
			if (edgeCache && payload.Status === 0) {
				await edgeCache.put(
					edgeCacheUrl,
					new Response(JSON.stringify(payload), {
						headers: {
							"Content-Type": "application/json",
							"Cache-Control": `public, max-age=${clampedTtl}`,
						},
					}),
				);
			}
		}

		if (payload.Status === 3) {
			throw new DnsLookupError("ENOTFOUND", `NXDOMAIN for ${name} (${type})`);
		}
		if (payload.Status !== 0) {
			throw new DnsLookupError("ESERVFAIL", `DoH status ${payload.Status} for ${name} (${type})`);
		}

		const expectedTypeNum = DNS_TYPE_NUM[type];
		const matching = (payload.Answer ?? []).filter((a) => a.type === expectedTypeNum);
		if (matching.length === 0) {
			throw new DnsLookupError("ENODATA", `No ${type} records for ${name}`);
		}
		return matching;
	}

	return {
		async resolve4(hostname: string): Promise<string[]> {
			const answers = await query(hostname, "A");
			return answers.map((a) => a.data.trim());
		},

		async resolve6(hostname: string): Promise<string[]> {
			const answers = await query(hostname, "AAAA");
			return answers.map((a) => a.data.trim());
		},

		async resolveNs(hostname: string): Promise<string[]> {
			const answers = await query(hostname, "NS");
			return answers.map((a) => stripTrailingDot(a.data.trim()).toLowerCase());
		},

		async resolveMx(hostname: string): Promise<MxRecord[]> {
			const answers = await query(hostname, "MX");
			return answers
				.map((a) => {
					const parts = a.data.trim().split(/\s+/);
					const priority = Number(parts[0] ?? 0);
					const exchange = stripTrailingDot(parts[1] ?? "").toLowerCase();
					return { priority: Number.isFinite(priority) ? priority : 0, exchange };
				})
				.filter((record) => record.exchange.length > 0);
		},

		async resolveTxt(hostname: string): Promise<string[]> {
			const answers = await query(hostname, "TXT");
			return answers.map((a) => unquoteTxt(a.data));
		},

		async resolveCname(hostname: string): Promise<string[]> {
			const answers = await query(hostname, "CNAME");
			return answers.map((a) => stripTrailingDot(a.data.trim()).toLowerCase());
		},

		async reverse(ip: string): Promise<string[]> {
			const arpa = ipToReverseArpa(ip);
			const answers = await query(arpa, "PTR");
			return answers.map((a) => stripTrailingDot(a.data.trim()).toLowerCase());
		},

		async lookupAll(hostname: string): Promise<LookupAddress[]> {
			const [v4, v6] = await Promise.allSettled([this.resolve4(hostname), this.resolve6(hostname)]);
			const out: LookupAddress[] = [];
			if (v4.status === "fulfilled") {
				for (const address of v4.value) out.push({ address, family: 4 });
			}
			if (v6.status === "fulfilled") {
				for (const address of v6.value) out.push({ address, family: 6 });
			}
			return out;
		},
	};
}
