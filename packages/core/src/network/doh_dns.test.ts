import { describe, expect, test } from "vitest";
import { assertPublicDnsHost, isIp, isPublicIp } from "../security/ip";
import { createDohDnsClient } from "./doh_dns";

describe("IP classification and SSRF protection (packages/core/src/security/ip.ts)", () => {
	test("isIp detects IPv4, IPv6, and invalid strings without node:net", () => {
		expect(isIp("93.184.216.34")).toBe(4);
		expect(isIp("2606:2800:220:1:248:1893:25c8:1946")).toBe(6);
		expect(isIp("example.com")).toBe(0);
		expect(isIp("999.1.1.1")).toBe(0);
		expect(isIp("")).toBe(0);
	});

	test("isPublicIp rejects RFC1918, loopback, link-local, CGNAT, and IPv4-mapped IPv6 private ranges", () => {
		expect(isPublicIp("93.184.216.34")).toBe(true);
		expect(isPublicIp("1.1.1.1")).toBe(true);
		expect(isPublicIp("2606:4700:4700::1111")).toBe(true);

		for (const privateIp of [
			"127.0.0.1",
			"10.0.0.1",
			"172.16.0.5",
			"192.168.1.10",
			"169.254.169.254",
			"100.64.0.1",
			"0.0.0.0",
			"::1",
			"fe80::1",
			"fc00::1",
			"::ffff:127.0.0.1",
			"::ffff:10.0.0.5",
			"::ffff:169.254.169.254",
		]) {
			expect(isPublicIp(privateIp)).toBe(false);
		}
	});
});

describe("DoH DNS Client (packages/core/src/network/doh_dns.ts)", () => {
	test("resolves A, AAAA, NS, MX, TXT, CNAME, PTR, and caches via in-isolate LRU (zero KV writes)", async () => {
		let fetchCalls = 0;
		const mockFetch: typeof fetch = async (input) => {
			fetchCalls++;
			const url = new URL(typeof input === "string" ? input : input instanceof URL ? input.toString() : input.url);
			const type = url.searchParams.get("type");
			const name = url.searchParams.get("name");
			if (name === "nx.example") {
				return Response.json({ Status: 3, Answer: [] });
			}
			if (name === "nodata.example") {
				return Response.json({ Status: 0, Answer: [] });
			}
			const answers: Record<string, Array<{ type: number; TTL: number; data: string }>> = {
				A: [{ type: 1, TTL: 300, data: "93.184.216.34" }],
				AAAA: [{ type: 28, TTL: 300, data: "2606:2800:220:1:248:1893:25c8:1946" }],
				NS: [{ type: 2, TTL: 600, data: "ns1.example.net." }],
				MX: [{ type: 15, TTL: 600, data: "10 mail.example.net." }],
				TXT: [{ type: 16, TTL: 600, data: '"v=spf1 include:_spf.example.net ~all"' }],
				CNAME: [{ type: 5, TTL: 300, data: "alias.example.net." }],
				PTR: [{ type: 12, TTL: 300, data: "one.one.one.one." }],
			};
			return Response.json({ Status: 0, Answer: answers[type ?? "A"] ?? [] });
		};

		const dns = createDohDnsClient({ fetchImpl: mockFetch });
		expect(await dns.resolve4("evil.example")).toEqual(["93.184.216.34"]);
		// Second call hits in-isolate LRU cache (no extra fetch!)
		expect(await dns.resolve4("evil.example")).toEqual(["93.184.216.34"]);
		expect(fetchCalls).toBe(1);

		expect(await dns.resolve6("evil.example")).toEqual(["2606:2800:220:1:248:1893:25c8:1946"]);
		expect(await dns.resolveNs("evil.example")).toEqual(["ns1.example.net"]);
		expect(await dns.resolveMx("evil.example")).toEqual([{ priority: 10, exchange: "mail.example.net" }]);
		expect(await dns.resolveTxt("evil.example")).toEqual(["v=spf1 include:_spf.example.net ~all"]);
		expect(await dns.resolveCname("evil.example")).toEqual(["alias.example.net"]);
		expect(await dns.reverse("1.1.1.1")).toEqual(["one.one.one.one"]);
		expect(await dns.lookupAll("evil.example")).toEqual([
			{ address: "93.184.216.34", family: 4 },
			{ address: "2606:2800:220:1:248:1893:25c8:1946", family: 6 },
		]);

		await expect(dns.resolve4("nx.example")).rejects.toMatchObject({ code: "ENOTFOUND" });
		await expect(dns.resolve4("nodata.example")).rejects.toMatchObject({ code: "ENODATA" });
	});

	test("falls back to dns.google on primary transport error and assertPublicDnsHost blocks private resolutions", async () => {
		const seenHosts: string[] = [];
		const mockFetch: typeof fetch = async (input) => {
			const url = new URL(typeof input === "string" ? input : input instanceof URL ? input.toString() : input.url);
			seenHosts.push(url.hostname);
			if (url.hostname === "cloudflare-dns.com") {
				throw new Error("primary transient failure");
			}
			const name = url.searchParams.get("name");
			if (name === "internal.evil.example") {
				return Response.json({ Status: 0, Answer: [{ type: 1, TTL: 60, data: "10.0.0.8" }] });
			}
			return Response.json({ Status: 0, Answer: [{ type: 1, TTL: 60, data: "93.184.216.34" }] });
		};

		const dns = createDohDnsClient({ fetchImpl: mockFetch });
		expect(await dns.resolve4("fallback.example")).toEqual(["93.184.216.34"]);
		expect(seenHosts).toEqual(["cloudflare-dns.com", "dns.google"]);

		await expect(assertPublicDnsHost("internal.evil.example", dns)).rejects.toThrow(/non-public|private/i);
		expect(await assertPublicDnsHost("fallback.example", dns)).toEqual(["93.184.216.34"]);
		expect(await assertPublicDnsHost("[93.184.216.34]", dns)).toEqual(["93.184.216.34"]);
		await expect(assertPublicDnsHost("127.0.0.1", dns)).rejects.toThrow(/non-public/i);
		await expect(assertPublicDnsHost("   ", dns)).rejects.toThrow(/non-empty/i);

		const emptyDns = createDohDnsClient({
			fetchImpl: async () => Response.json({ Status: 3, Answer: [] }),
		});
		await expect(assertPublicDnsHost("gone.example", emptyDns)).rejects.toThrow(/no addresses/i);
	});
});
