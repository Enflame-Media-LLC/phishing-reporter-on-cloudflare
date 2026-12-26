import { assertPublicDnsHost } from "../security/ip";
import type { DnsClient } from "./doh_dns";

export const MAX_WHOIS_BYTES = 1024 * 1024;
export const WHOIS_TIMEOUT_MS = 12_000;
export const IANA_WHOIS_SERVER = "whois.iana.org";
const TLD_REFERRAL_KV_TTL_SECONDS = 86_400;

const SAFE_WHOIS_HOST_RE = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$/i;
const SAFE_WHOIS_QUERY_RE = /^[a-zA-Z0-9.:/_=-]{1,255}$/;
const REFERRAL_LINE_RE = /^\s*(?:refer|whois|registrar whois server)\s*:\s*([a-z0-9.-]+)/im;

export interface Port43Socket {
	readable: ReadableStream<Uint8Array>;
	writable: WritableStream<Uint8Array>;
	close(): Promise<void>;
}

export type Port43SocketConnector = (address: {
	hostname: string;
	port: number;
}) => Port43Socket | Promise<Port43Socket>;

export interface Port43QueryResult {
	server: string;
	query: string;
	raw: string;
	truncated: boolean;
}

export interface Port43WhoisClient {
	queryServer(server: string, query: string): Promise<Port43QueryResult>;
	lookupDomain(domain: string): Promise<Port43QueryResult>;
}

export interface Port43WhoisClientOptions {
	dns: DnsClient;
	/** Optional KV namespace used STRICTLY for low-cardinality TLD WHOIS referral caching (24h TTL). */
	kv?: KVNamespace;
	connectSocket?: Port43SocketConnector;
	timeoutMs?: number;
	maxBytes?: number;
}

async function defaultCloudflareConnect(address: { hostname: string; port: number }): Promise<Port43Socket> {
	const mod = (await import("cloudflare:sockets")) as unknown as {
		connect(addr: { hostname: string; port: number }): Port43Socket;
	};
	return mod.connect(address);
}

function validateWhoisHost(server: string): string {
	const clean = server.trim().toLowerCase();
	if (!SAFE_WHOIS_HOST_RE.test(clean)) {
		throw new Error(`Invalid WHOIS server hostname: "${server}"`);
	}
	return clean;
}

function validateWhoisQuery(query: string): string {
	const clean = query.trim();
	if (!SAFE_WHOIS_QUERY_RE.test(clean) || /[\r\n]/.test(query)) {
		throw new Error(`Invalid WHOIS query string: "${query}"`);
	}
	return clean;
}

export function extractWhoisReferral(raw: string): string | undefined {
	const match = REFERRAL_LINE_RE.exec(raw);
	const candidate = match?.[1]?.trim().toLowerCase();
	return candidate && SAFE_WHOIS_HOST_RE.test(candidate) ? candidate : undefined;
}

export function createPort43WhoisClient(options: Port43WhoisClientOptions): Port43WhoisClient {
	const connectSocket = options.connectSocket ?? defaultCloudflareConnect;
	const timeoutMs = options.timeoutMs ?? WHOIS_TIMEOUT_MS;
	const maxBytes = options.maxBytes ?? MAX_WHOIS_BYTES;

	async function queryServer(serverInput: string, queryInput: string): Promise<Port43QueryResult> {
		const server = validateWhoisHost(serverInput);
		const query = validateWhoisQuery(queryInput);

		// SSRF guard: verify WHOIS server resolves exclusively to globally routable public IPs before dialing port 43.
		await assertPublicDnsHost(server, options.dns);

		const socket = await connectSocket({ hostname: server, port: 43 });

		let timer: ReturnType<typeof setTimeout> | undefined;
		const timeoutPromise = new Promise<never>((_, reject) => {
			timer = setTimeout(() => {
				void socket.close().catch(() => undefined);
				reject(new Error(`WHOIS query to ${server}:43 timed out after ${timeoutMs}ms`));
			}, timeoutMs);
		});

		const readPromise = (async (): Promise<Port43QueryResult> => {
			const writer = socket.writable.getWriter();
			try {
				await writer.write(new TextEncoder().encode(`${query}\r\n`));
			} finally {
				await writer.close().catch(() => undefined);
			}

			const reader = socket.readable.getReader();
			const chunks: Uint8Array[] = [];
			let totalBytes = 0;
			let truncated = false;

			try {
				while (true) {
					const { done, value } = await reader.read();
					if (done) break;
					if (!value || value.byteLength === 0) continue;

					if (totalBytes + value.byteLength > maxBytes) {
						const remaining = maxBytes - totalBytes;
						if (remaining > 0) {
							chunks.push(value.subarray(0, remaining));
							totalBytes += remaining;
						}
						truncated = true;
						break;
					}
					chunks.push(value);
					totalBytes += value.byteLength;
				}
			} finally {
				reader.releaseLock();
			}

			const combined = new Uint8Array(totalBytes);
			let offset = 0;
			for (const chunk of chunks) {
				combined.set(chunk, offset);
				offset += chunk.byteLength;
			}

			return {
				server,
				query,
				raw: new TextDecoder().decode(combined),
				truncated,
			};
		})();

		try {
			return await Promise.race([readPromise, timeoutPromise]);
		} finally {
			if (timer !== undefined) clearTimeout(timer);
			await socket.close().catch(() => undefined);
		}
	}

	async function lookupDomain(domainInput: string): Promise<Port43QueryResult> {
		const domain = validateWhoisQuery(domainInput).toLowerCase();
		const labels = domain.split(".");
		const tld = labels[labels.length - 1] ?? "";
		const kvKey = `whois:tld:${tld}`;

		let tldServer = tld && options.kv ? ((await options.kv.get(kvKey)) ?? undefined) : undefined;
		if (!tldServer) {
			const ianaRes = await queryServer(IANA_WHOIS_SERVER, tld || domain);
			tldServer = extractWhoisReferral(ianaRes.raw);
			if (!tldServer) {
				return ianaRes;
			}
			if (tld && options.kv) {
				await options.kv.put(kvKey, tldServer, { expirationTtl: TLD_REFERRAL_KV_TTL_SECONDS });
			}
		}

		const tldRes = await queryServer(tldServer, domain);
		const registrarServer = extractWhoisReferral(tldRes.raw);
		if (registrarServer && registrarServer !== tldServer) {
			try {
				return await queryServer(registrarServer, domain);
			} catch {
				return tldRes;
			}
		}
		return tldRes;
	}

	return {
		queryServer,
		lookupDomain,
	};
}
