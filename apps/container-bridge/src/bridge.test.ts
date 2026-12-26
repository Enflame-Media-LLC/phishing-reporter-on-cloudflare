import { existsSync } from "node:fs";
import { describe, expect, test, vi } from "vitest";
import { buildAddressBarOverlaySvg, escapeXml, truncateAddressBarUrl } from "./address_bar";
import {
	certMatchesDomain,
	executeOriginProbeSlice,
	MAX_SWEEP_ADDRESSES,
	parseIpv4ToUint32,
	SWEEP_SLICE_ADDRESSES,
	uint32ToIpv4,
	validatePublicSweepTargets,
} from "./origin_probe_handler";
import { createBridgeRequestHandler } from "./server";

describe("Task 18 (PSH-18): Scale-to-zero Cloudflare Containers Bridge", () => {
	test("blocks private/non-public IPv4 ranges in origin_probe_handler and verifies TLS cert + kit hash on public IPs", async () => {
		expect(() => validatePublicSweepTargets("10.0.0.0/28")).toThrow(/non-public|private/i);
		expect(() => validatePublicSweepTargets("127.0.0.0/30")).toThrow(/non-public|private/i);
		expect(() => validatePublicSweepTargets("169.254.169.0/28")).toThrow(/non-public|private/i);
		expect(() => validatePublicSweepTargets("192.168.1.0/29")).toThrow(/non-public|private/i);
		expect(() => validatePublicSweepTargets("198.51.100.0/30")).toThrow(/non-public|private/i);

		const publicTargets = validatePublicSweepTargets("93.184.216.0/30");
		expect(publicTargets).toEqual(["93.184.216.0", "93.184.216.1", "93.184.216.2", "93.184.216.3"]);

		const kitHash = "b".repeat(64);
		const probeRes = await executeOriginProbeSlice(
			{
				taskId: "slice-1",
				domain: "phish-origin.example",
				cidr: "93.184.216.0/30",
				expectedKitHashes: [kitHash],
				callback: {
					workflowName: "ORIGIN_SWEEP_WORKFLOW",
					instanceId: "inst-1",
					eventType: "origin_slice.completed",
					token: "a".repeat(32),
				},
			},
			{
				probeHost: async (ip) =>
					ip === "93.184.216.2"
						? { certNames: ["phish-origin.example"], certFingerprint256: "f".repeat(64), kitHash }
						: null,
			},
		);

		expect(probeRes.status).toBe("completed");
		expect(probeRes.probedCount).toBe(4);
		expect(probeRes.matches).toHaveLength(1);
		expect(probeRes.matches[0]?.ip).toBe("93.184.216.2");
	});

	test("stamps address bar with XML-escaped URL and returns 202 + HMAC callback + GET /tasks/:taskId + unlinks /tmp in finally", async () => {
		const svg = buildAddressBarOverlaySvg('https://evil.example/login?a=1&b=<script>"x"</script>', 1280);
		expect(svg).not.toContain("<script>");
		expect(svg).toContain("&lt;script&gt;");
		expect(svg).toContain("&amp;");

		const callbackCalls: Array<{ url: string; token: string | null; body: unknown }> = [];
		let createdTmpPath = "";
		const secret = "bridge-shared-secret-1234567890";

		const handler = createBridgeRequestHandler({
			bridgeSecret: secret,
			callbackBaseUrl: "https://worker-jobs.internal",
			fetchImpl: (async (input: RequestInfo | URL, init?: RequestInit) => {
				const url = typeof input === "string" ? input : input instanceof URL ? input.toString() : input.url;
				const headers = new Headers(init?.headers);
				callbackCalls.push({
					url,
					token: headers.get("x-callback-token"),
					body: init?.body ? JSON.parse(String(init.body)) : null,
				});
				return Response.json({ ok: true }, { status: 202 });
			}) as typeof fetch,
			onTempFileCreated: (p) => {
				createdTmpPath = p;
			},
			runBrowserTask: vi.fn(async (req) => ({
				taskId: req.taskId,
				status: "completed" as const,
				artifactKeys: ["blobs/11/22/33"],
				summaryJson: { finalUrl: req.targetUrl },
			})),
		});

		// Reject unauthenticated call
		const unauth = await handler(new Request("https://bridge/browser/visit", { method: "POST", body: "{}" }));
		expect(unauth.status).toBe(401);

		// Authenticated POST /browser/visit returns 202 immediately with { taskId, accepted: true }
		const startRes = await handler(
			new Request("https://bridge/browser/visit", {
				method: "POST",
				headers: { "content-type": "application/json", "x-bridge-secret": secret },
				body: JSON.stringify({
					taskId: "visit-task-99",
					kind: "visit",
					targetUrl: "https://evil-bridge.example/login",
					egress: "phishing",
					submissionId: "720575940379279360",
					callback: {
						workflowName: "WEBSITE_VISIT_WORKFLOW",
						instanceId: "visit-inst-99",
						eventType: "visit.completed",
						token: "hmac-token-1234567890abcdef",
					},
				}),
			}),
		);
		expect(startRes.status).toBe(202);
		expect(await startRes.json()).toEqual({ taskId: "visit-task-99", accepted: true });

		// Wait briefly for async task completion & callback emission
		await new Promise((r) => setTimeout(r, 40));

		const statusRes = await handler(
			new Request("https://bridge/tasks/visit-task-99", {
				method: "GET",
				headers: { "x-bridge-secret": secret },
			}),
		);
		expect(statusRes.status).toBe(200);
		const statusJson = (await statusRes.json()) as { status: string; artifactKeys?: string[] };
		expect(statusJson.status).toBe("completed");
		expect(statusJson.artifactKeys).toEqual(["blobs/11/22/33"]);

		expect(callbackCalls).toHaveLength(1);
		expect(callbackCalls[0]?.url).toBe(
			"https://worker-jobs.internal/internal/workflow-event/WEBSITE_VISIT_WORKFLOW/visit-inst-99",
		);
		expect(callbackCalls[0]?.token).toBe("hmac-token-1234567890abcdef");

		// Ephemeral /tmp staging file MUST have been unlinked in finally!
		expect(createdTmpPath).toBeTruthy();
		expect(existsSync(createdTmpPath)).toBe(false);
	});

	test("covers address_bar XML escaping, truncation, clamping, and HTTP/HTTPS badges", () => {
		expect(escapeXml(`a&b<c>d"e'f`)).toBe("a&amp;b&lt;c&gt;d&quot;e&#39;f");
		expect(truncateAddressBarUrl("  https://ok.example/a\r\n\t\u0000\u007f  ", 50)).toBe("https://ok.example/a");
		expect(truncateAddressBarUrl("a".repeat(110))).toBe("a".repeat(110));
		expect(truncateAddressBarUrl("a".repeat(111))).toBe(`${"a".repeat(109)}…`);
		expect(truncateAddressBarUrl("https://long.example/1234567890", 12)).toBe("https://lon…");
		expect(truncateAddressBarUrl("abcdef", 1)).toBe("a…");

		const narrowHttp = buildAddressBarOverlaySvg("http://insecure.example/p", 100, { height: 10 });
		expect(narrowHttp).toContain(
			'<svg xmlns="http://www.w3.org/2000/svg" width="320" height="32" viewBox="0 0 320 32">',
		);
		expect(narrowHttp).toContain('cy="16"');
		expect(narrowHttp).toContain('x="76" y="2" width="228" height="28"');
		expect(narrowHttp).toContain('x="86" y="7" width="44" height="18" rx="9" fill="#dc2626"');
		expect(narrowHttp).toContain('x="108" y="20"');
		expect(narrowHttp).toContain('x="140" y="21"');
		expect(narrowHttp).toContain(">HTTP<");
		expect(narrowHttp).toContain(">http://insecure.example/p<");

		const wideHttps = buildAddressBarOverlaySvg("HTTPS://secure.example/p", 9999, { height: 60 });
		expect(wideHttps).toContain('width="4096" height="60" viewBox="0 0 4096 60"');
		expect(wideHttps).toContain('x="76" y="16" width="4004" height="28"');
		expect(wideHttps).toContain('fill="#16a34a"');
		expect(wideHttps).toContain(">HTTPS<");

		const defaultHeight = buildAddressBarOverlaySvg("https://secure.example", 800, { secure: false });
		expect(defaultHeight).toContain('width="800" height="44" viewBox="0 0 800 44"');
		expect(defaultHeight).toContain('fill="#dc2626"');
		expect(defaultHeight).toContain(">HTTP<");
	});

	test("covers origin_probe_handler IPv4 parsing, CIDR validation boundaries, wildcards, and negative matches", async () => {
		expect(MAX_SWEEP_ADDRESSES).toBe(4_096);
		expect(SWEEP_SLICE_ADDRESSES).toBe(256);

		expect(parseIpv4ToUint32("93.184.216.34")).toBe(1572395042);
		expect(uint32ToIpv4(1572395042)).toBe("93.184.216.34");
		expect(parseIpv4ToUint32("1.2.3")).toBeNull();
		expect(parseIpv4ToUint32("01.2.3.4")).toBeNull();
		expect(parseIpv4ToUint32("256.1.1.1")).toBeNull();
		expect(parseIpv4ToUint32("1.2.3.abc")).toBeNull();
		expect(parseIpv4ToUint32("0.0.0.0")).toBe(0);

		expect(() => validatePublicSweepTargets("93.184.216.34")).toThrow(/CIDR syntax/i);
		expect(() => validatePublicSweepTargets("/24")).toThrow(/CIDR syntax/i);
		expect(() => validatePublicSweepTargets("93.184.216.0/24/1")).toThrow(/CIDR syntax/i);
		expect(() => validatePublicSweepTargets("93.184.216.0/abc")).toThrow(/prefix/i);
		expect(() => validatePublicSweepTargets("93.184.216.0/33")).toThrow(/CIDR value/i);
		expect(() => validatePublicSweepTargets("93.184.216.0/19")).toThrow(/max sweep size/i);
		expect(validatePublicSweepTargets("93.184.216.34/32")).toEqual(["93.184.216.34"]);
		expect(validatePublicSweepTargets("93.184.216.35/30")).toEqual([
			"93.184.216.32",
			"93.184.216.33",
			"93.184.216.34",
			"93.184.216.35",
		]);

		// Wildcard & SAN matching
		expect(certMatchesDomain(["Phish.Example."], "phish.example")).toBe(true);
		expect(certMatchesDomain(["*.example.com"], "login.example.com")).toBe(true);
		expect(certMatchesDomain(["*.example.com"], "a.b.example.com")).toBe(false);
		expect(certMatchesDomain(["*.example.com"], "example.com")).toBe(false);
		expect(certMatchesDomain(["*.com"], "example.com")).toBe(false);
		expect(certMatchesDomain(["", "other.example"], "")).toBe(false);

		const kitHash = "c".repeat(64);
		// Rejects wrong kit hash & wrong cert SAN; accepts uppercase kit hash + wildcard cert
		const res = await executeOriginProbeSlice(
			{
				taskId: "slice-2",
				domain: "login.phish-origin.example",
				cidr: "93.184.216.32/30",
				expectedKitHashes: [kitHash],
				callback: {
					workflowName: "ORIGIN_SWEEP_WORKFLOW",
					instanceId: "inst-2",
					eventType: "origin_slice.completed",
					token: "a".repeat(32),
				},
			},
			{
				probeHost: async (ip) => {
					if (ip === "93.184.216.32") {
						return {
							certNames: ["*.phish-origin.example"],
							certFingerprint256: "1".repeat(64),
							kitHash: "d".repeat(64),
						};
					}
					if (ip === "93.184.216.33") {
						return { certNames: ["unrelated.example"], certFingerprint256: "2".repeat(64), kitHash };
					}
					if (ip === "93.184.216.34") {
						return {
							certNames: ["*.phish-origin.example"],
							certFingerprint256: "3".repeat(64),
							kitHash: kitHash.toUpperCase(),
						};
					}
					return null;
				},
			},
		);
		expect(res.matches).toEqual([
			{
				ip: "93.184.216.34",
				certNames: ["*.phish-origin.example"],
				certFingerprint256: "3".repeat(64),
				matchedKitHash: kitHash,
			},
		]);

		// Default probeHost returns 0 matches cleanly
		const emptyRes = await executeOriginProbeSlice({
			taskId: "slice-3",
			domain: "login.phish-origin.example",
			cidr: "93.184.216.34/32",
			expectedKitHashes: [kitHash],
			callback: {
				workflowName: "ORIGIN_SWEEP_WORKFLOW",
				instanceId: "inst-3",
				eventType: "origin_slice.completed",
				token: "a".repeat(32),
			},
		});
		expect(emptyRes.probedCount).toBe(1);
		expect(emptyRes.matches).toEqual([]);
	});
});
