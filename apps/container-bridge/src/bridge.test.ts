import { existsSync } from "node:fs";
import { describe, expect, test, vi } from "vitest";
import { buildAddressBarOverlaySvg } from "./address_bar";
import { executeOriginProbeSlice, validatePublicSweepTargets } from "./origin_probe_handler";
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
});
