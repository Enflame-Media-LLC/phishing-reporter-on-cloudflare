import { describe, expect, test } from "vitest";
import type { DnsClient } from "./doh_dns";
import { createPort43WhoisClient, MAX_WHOIS_BYTES, type Port43Socket, type Port43SocketConnector } from "./port43";

function makeMockSocket(chunks: Uint8Array[], delayMs = 0): { socket: Port43Socket; written: string[] } {
	const written: string[] = [];
	const readable = new ReadableStream<Uint8Array>({
		async start(controller) {
			if (delayMs > 0) {
				await new Promise((r) => setTimeout(r, delayMs));
			}
			for (const chunk of chunks) {
				controller.enqueue(chunk);
			}
			controller.close();
		},
	});
	const writable = new WritableStream<Uint8Array>({
		write(chunk) {
			written.push(new TextDecoder().decode(chunk));
		},
	});
	return {
		written,
		socket: {
			readable,
			writable,
			close: async () => undefined,
		},
	};
}

const publicDns: DnsClient = {
	resolve4: async (host) => (host === "private.whois.test" ? ["127.0.0.1"] : ["199.7.59.74"]),
	resolve6: async () => [],
	resolveNs: async () => [],
	resolveMx: async () => [],
	resolveTxt: async () => [],
	resolveCname: async () => [],
	reverse: async () => [],
	lookupAll: async (host) =>
		host === "private.whois.test" ? [{ address: "127.0.0.1", family: 4 }] : [{ address: "199.7.59.74", family: 4 }],
};

describe("Port-43 WHOIS Client (packages/core/src/network/port43.ts)", () => {
	test("follows IANA -> TLD referral and caches TLD referral in KV (24h TTL)", async () => {
		const kvStore = new Map<string, { value: string; expirationTtl?: number }>();
		const mockKv = {
			get: async (k: string) => kvStore.get(k)?.value ?? null,
			put: async (k: string, v: string, opts?: { expirationTtl?: number }) => {
				kvStore.set(k, { value: v, expirationTtl: opts?.expirationTtl });
			},
		} as unknown as KVNamespace;

		const dialed: string[] = [];
		const connector: Port43SocketConnector = ({ hostname }) => {
			dialed.push(hostname);
			if (hostname === "whois.iana.org") {
				return makeMockSocket([new TextEncoder().encode("refer: whois.verisign-grs.com\r\n")]).socket;
			}
			return makeMockSocket([
				new TextEncoder().encode("Domain Name: EVIL.COM\r\nRegistrar Abuse Contact Email: abuse@registrar.test\r\n"),
			]).socket;
		};

		const client = createPort43WhoisClient({ dns: publicDns, kv: mockKv, connectSocket: connector });
		const first = await client.lookupDomain("evil.com");
		expect(first.server).toBe("whois.verisign-grs.com");
		expect(first.raw).toContain("abuse@registrar.test");
		expect(dialed).toEqual(["whois.iana.org", "whois.verisign-grs.com"]);
		expect(kvStore.get("whois:tld:com")?.expirationTtl).toBe(86_400);

		// Second lookup skips whois.iana.org by hitting KV TLD cache!
		const second = await client.lookupDomain("other.com");
		expect(second.server).toBe("whois.verisign-grs.com");
		expect(dialed).toEqual(["whois.iana.org", "whois.verisign-grs.com", "whois.verisign-grs.com"]);
	});

	test("blocks CRLF injection, rejects private WHOIS server IPs (SSRF), enforces 1 MiB cap and timeout", async () => {
		const connector: Port43SocketConnector = () => {
			const big = new Uint8Array(MAX_WHOIS_BYTES + 4096);
			big.fill(65); // 'A'
			return makeMockSocket([big]).socket;
		};
		const client = createPort43WhoisClient({ dns: publicDns, connectSocket: connector, timeoutMs: 200 });

		await expect(client.queryServer("whois.verisign-grs.com", "evil.com\r\nINJECT")).rejects.toThrow(/invalid/i);
		await expect(client.queryServer("bad host!", "evil.com")).rejects.toThrow(/invalid/i);
		await expect(client.queryServer("private.whois.test", "evil.com")).rejects.toThrow(/non-public|private/i);

		const truncated = await client.queryServer("whois.verisign-grs.com", "evil.com");
		expect(truncated.truncated).toBe(true);
		expect(truncated.raw.length).toBeLessThanOrEqual(MAX_WHOIS_BYTES);

		const slowClient = createPort43WhoisClient({
			dns: publicDns,
			timeoutMs: 30,
			connectSocket: () => makeMockSocket([new TextEncoder().encode("late")], 250).socket,
		});
		await expect(slowClient.queryServer("whois.verisign-grs.com", "evil.com")).rejects.toThrow(/timed out/i);
	});
});
