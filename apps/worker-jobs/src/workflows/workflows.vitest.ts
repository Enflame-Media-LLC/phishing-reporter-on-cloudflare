import { env } from "cloudflare:test";
import {
	abuseProviderRuns,
	createAbuseRepo,
	createD1Db,
	createSubmissionsRepo,
	MemoryDistributedLock,
	R2BlobStore,
} from "@phishing/db";
import { applyD1Migrations } from "@phishing/db/test-helpers";
import type { BrowserBridgeClient, CloudflareEnv, OriginProbeClient, QueueJobMessage } from "@phishing/shared";
import { generateId } from "@phishing/shared";
import { eq } from "drizzle-orm";
import { beforeAll, describe, expect, it, vi } from "vitest";
import {
	handleWorkflowCallbackRequest,
	runInvestigationWorkflow,
	runOriginSweepWorkflow,
	runProviderPortalWorkflow,
	runWebsiteVisitWorkflow,
	signWorkflowCallbackToken,
} from "./index";

interface MockStepRecorder {
	step: WorkflowStep;
	stepOutputs: Array<{ name: string; bytes: number; value: unknown }>;
	sleeps: Array<{ name: string; duration: string }>;
}

function createMockWorkflowStep(
	options: {
		waitForEventImpl?: (name: string, opts: { type: string; timeout?: string }) => Promise<{ payload: unknown }>;
	} = {},
): MockStepRecorder {
	const stepOutputs: Array<{ name: string; bytes: number; value: unknown }> = [];
	const sleeps: Array<{ name: string; duration: string }> = [];

	const step = {
		async do<T>(name: string, fnOrOpts: (() => Promise<T> | T) | unknown, maybeFn?: () => Promise<T> | T): Promise<T> {
			const fn = (typeof fnOrOpts === "function" ? fnOrOpts : maybeFn) as () => Promise<T> | T;
			const result = await fn();
			const serialized = JSON.stringify(result ?? null);
			const bytes = new TextEncoder().encode(serialized).byteLength;
			stepOutputs.push({ name, bytes, value: result });
			return result;
		},
		async sleep(name: string, duration: string): Promise<void> {
			sleeps.push({ name, duration });
		},
		async waitForEvent(name: string, opts: { type: string; timeout?: string }) {
			if (options.waitForEventImpl) {
				const res = await options.waitForEventImpl(name, opts);
				const bytes = new TextEncoder().encode(JSON.stringify(res.payload ?? null)).byteLength;
				stepOutputs.push({ name, bytes, value: res.payload });
				return res;
			}
			throw new Error("waitForEvent timeout");
		},
	} as unknown as WorkflowStep;

	return { step, stepOutputs, sleeps };
}

describe("Task 17 (PSH-17): 5 Cloudflare Workflows with async 202 + waitForEvent + HMAC callback", () => {
	beforeAll(async () => {
		const base = env as unknown as CloudflareEnv;
		await applyD1Migrations(base.DB);
	});

	it("authenticates internal Workflow sendEvent callbacks via HMAC and rejects invalid tokens", async () => {
		const base = env as unknown as CloudflareEnv;
		const sendEvent = vi.fn(async () => {});
		const testEnv: CloudflareEnv = {
			...base,
			INTERNAL_CALLBACK_SECRET: "workflow-hmac-secret-1234567890abcdef",
			WEBSITE_VISIT_WORKFLOW: {
				create: vi.fn(),
				get: vi.fn(async (id: string) => ({
					id,
					status: async () => ({ status: "running" }),
					sendEvent,
				})),
			},
		};

		const badRes = await handleWorkflowCallbackRequest(
			new Request("https://internal/internal/workflow-event/WEBSITE_VISIT_WORKFLOW/visit-123", {
				method: "POST",
				headers: { "content-type": "application/json", "x-callback-token": "wrong-token" },
				body: JSON.stringify({ type: "task.completed", payload: { status: "completed" } }),
			}),
			testEnv,
		);
		expect(badRes.status).toBe(401);
		expect(sendEvent).toHaveBeenCalledTimes(0);

		const validToken = await signWorkflowCallbackToken(testEnv.INTERNAL_CALLBACK_SECRET!, {
			workflowName: "WEBSITE_VISIT_WORKFLOW",
			instanceId: "visit-123",
			eventType: "task.completed",
		});
		const okRes = await handleWorkflowCallbackRequest(
			new Request("https://internal/internal/workflow-event/WEBSITE_VISIT_WORKFLOW/visit-123", {
				method: "POST",
				headers: { "content-type": "application/json", "x-callback-token": validToken },
				body: JSON.stringify({ type: "task.completed", payload: { taskId: "t1", status: "completed" } }),
			}),
			testEnv,
		);
		expect(okRes.status).toBe(202);
		expect(sendEvent).toHaveBeenCalledTimes(1);
	});

	it("WebsiteVisitWorkflow runs async startTask + waitForEvent timeout fallback, keeps all steps < 64 KiB, and guarantees DO cleanup", async () => {
		const base = env as unknown as CloudflareEnv;
		const db = createD1Db(base.DB);
		const blobs = new R2BlobStore(base.ARTIFACTS_BUCKET);
		const sub = await createSubmissionsRepo({ db, blobs }).create({
			kind: "website",
			dedupeKey: `wf-visit-${generateId().toString()}`,
			status: "queued",
			data: { kind: "website", website: { url: "https://wf-visit.example/login" } },
		});

		const runHubCalls: string[] = [];
		const liveHubCalls: string[] = [];
		const lockCalls: string[] = [];
		const sentPriority: QueueJobMessage[] = [];

		const testEnv: CloudflareEnv = {
			...base,
			INTERNAL_CALLBACK_SECRET: "workflow-hmac-secret-1234567890abcdef",
			PRIORITY_QUEUE: {
				send: vi.fn(async (m: QueueJobMessage) => {
					sentPriority.push(m);
				}),
				sendBatch: vi.fn(),
			} as unknown as Queue<QueueJobMessage>,
			RUN_STREAM_HUB: {
				idFromName: () => ({}) as DurableObjectId,
				get: () =>
					({
						fetch: async (url: string) => {
							runHubCalls.push(url);
							return Response.json({ ok: true });
						},
					}) as unknown as DurableObjectStub,
			} as unknown as DurableObjectNamespace,
			LIVE_VISIT_HUB: {
				idFromName: () => ({}) as DurableObjectId,
				get: () =>
					({
						fetch: async (url: string) => {
							liveHubCalls.push(url);
							return Response.json({ ok: true });
						},
					}) as unknown as DurableObjectStub,
			} as unknown as DurableObjectNamespace,
			COORDINATOR_LOCK_DO: {
				idFromName: () => ({}) as DurableObjectId,
				get: () =>
					({
						fetch: async (url: string) => {
							lockCalls.push(url);
							return Response.json({ released: true });
						},
					}) as unknown as DurableObjectStub,
			} as unknown as DurableObjectNamespace,
		};

		const bridge: BrowserBridgeClient = {
			startTask: vi.fn(async (req) => ({ taskId: req.taskId, accepted: true as const })),
			getTaskStatus: vi.fn(async (taskId) => ({
				taskId,
				status: "completed" as const,
				artifactKeys: ["blobs/aa/bb/cc"],
				summaryJson: { finalUrl: "https://wf-visit.example/login", verdict: "phishing" },
			})),
			cancelTask: vi.fn(async () => {}),
		};

		// Simulate missed callback (waitForEvent throws timeout) -> recovers via getTaskStatus fallback!
		const recorder = createMockWorkflowStep({
			waitForEventImpl: async () => {
				throw new Error("Timed out waiting for event");
			},
		});

		await runWebsiteVisitWorkflow(
			{
				instanceId: `visit-${sub.id.toString()}`,
				timestamp: new Date(),
				payload: { jobId: generateId().toString(), submissionId: sub.id.toString(), reporterKey: "rep-1" },
			},
			recorder.step,
			testEnv,
			{ browserBridge: bridge },
		);

		expect(bridge.startTask).toHaveBeenCalledTimes(1);
		expect(bridge.getTaskStatus).toHaveBeenCalledTimes(1);
		expect(runHubCalls.length).toBeGreaterThanOrEqual(1);
		expect(liveHubCalls.some((u) => u.includes("/end"))).toBe(true);
		expect(lockCalls.some((u) => u.includes("/slots/release"))).toBe(true);
		expect(sentPriority.some((m) => m.jobType === "resolve_report")).toBe(true);

		for (const out of recorder.stepOutputs) {
			expect(out.bytes, `step ${out.name} must be < 64 KiB`).toBeLessThan(64 * 1024);
		}
	});

	it("ProviderPortalWorkflow writes durable task_started marker and settles interrupted task_started as unknown_external_state without replay", async () => {
		const base = env as unknown as CloudflareEnv;
		const db = createD1Db(base.DB);
		const blobs = new R2BlobStore(base.ARTIFACTS_BUCKET);
		const abuseRepo = createAbuseRepo({ db, blobs, locks: new MemoryDistributedLock() });

		const { report, targets } = await abuseRepo.createReportWithTargets({
			trackingTokenHash: `pt-${generateId().toString()}`,
			requestPayloadHash: "h",
			allegationCategory: "phishing",
			description: "Portal submission",
			targets: [
				{
					ordinal: 0,
					originalInput: "https://portal-phish.example",
					originalInputs: ["https://portal-phish.example"],
					normalizedTarget: "portal-phish.example",
					targetType: "domain",
				},
			],
		});
		const route = await abuseRepo.createRoute({
			reportId: report.id,
			targetId: targets[0]!.id,
			routeKey: `portal:cf:${generateId().toString()}`,
			providerRegistryKey: "cloudflare",
			providerDisplayName: "Cloudflare",
			routeType: "provider_submission",
			resolverProvenance: {},
			resolutionSnapshot: { portalUrl: "https://abuse.cloudflare.com" },
			status: "queued",
		});

		// Pre-create an interrupted run already in `task_started` state!
		const interruptedRun = await abuseRepo.createProviderRun({
			reportId: report.id,
			routeId: route.id,
			providerPayload: { url: "https://portal-phish.example" },
			payloadHash: "p-hash",
			correlationKey: `corr-${generateId().toString()}`,
			executionStatus: "task_started",
		});

		const bridge: BrowserBridgeClient = {
			startTask: vi.fn(async (req) => ({ taskId: req.taskId, accepted: true as const })),
			getTaskStatus: vi.fn(async (taskId) => ({ taskId, status: "completed" as const })),
			cancelTask: vi.fn(async () => {}),
		};

		const recorder = createMockWorkflowStep();
		const res = await runProviderPortalWorkflow(
			{
				instanceId: `portal-${interruptedRun.id.toString()}`,
				timestamp: new Date(),
				payload: {
					jobId: generateId().toString(),
					reportId: report.id.toString(),
					routeId: route.id.toString(),
					runId: interruptedRun.id.toString(),
				},
			},
			recorder.step,
			{ ...base, INTERNAL_CALLBACK_SECRET: "workflow-hmac-secret-1234567890abcdef" },
			{ browserBridge: bridge },
		);

		expect(res.outcome).toBe("unknown_external_state");
		expect(bridge.startTask).toHaveBeenCalledTimes(0); // NEVER replayed!
		const [runRow] = await db.select().from(abuseProviderRuns).where(eq(abuseProviderRuns.id, interruptedRun.id));
		expect(runRow?.executionStatus).toBe("unknown_external_state");
	});

	it("InvestigationWorkflow uses step.sleep polling and releases parent report via releaseAfterFailedInvestigation, and OriginSweepWorkflow paces DNS + dispatches CIDR slice", async () => {
		const base = env as unknown as CloudflareEnv;
		const db = createD1Db(base.DB);
		const blobs = new R2BlobStore(base.ARTIFACTS_BUCKET);
		const abuseRepo = createAbuseRepo({ db, blobs, locks: new MemoryDistributedLock() });

		const { report } = await abuseRepo.createReportWithTargets({
			trackingTokenHash: `inv-${generateId().toString()}`,
			requestPayloadHash: "h",
			allegationCategory: "malware",
			description: "Held for malware investigation",
			status: "investigating",
			targets: [
				{
					ordinal: 0,
					originalInput: "https://malware.example/drop.exe",
					originalInputs: ["https://malware.example/drop.exe"],
					normalizedTarget: "malware.example",
					targetType: "domain",
				},
			],
		});

		const prioritySent: QueueJobMessage[] = [];
		const testEnv: CloudflareEnv = {
			...base,
			INTERNAL_CALLBACK_SECRET: "workflow-hmac-secret-1234567890abcdef",
			PRIORITY_QUEUE: {
				send: vi.fn(async (m: QueueJobMessage) => {
					prioritySent.push(m);
				}),
				sendBatch: vi.fn(),
			} as unknown as Queue<QueueJobMessage>,
		};

		const invRecorder = createMockWorkflowStep();
		const invResult = await runInvestigationWorkflow(
			{
				instanceId: `inv-${report.id.toString()}`,
				timestamp: new Date(),
				payload: { jobId: generateId().toString(), reportId: report.id.toString() },
			},
			invRecorder.step,
			testEnv,
			{
				pollScanner: async () => {
					throw new Error("Scanner API offline");
				},
			},
		);
		expect(invResult.releasedAfterFailure).toBe(true);
		expect(invRecorder.sleeps.length).toBeGreaterThanOrEqual(1);
		const releasedReport = await abuseRepo.getReport(report.id);
		expect(releasedReport?.status).toBe("accepted");
		expect(prioritySent.some((m) => m.jobType === "resolve_report")).toBe(true);

		// OriginSweepWorkflow
		const originClient: OriginProbeClient = {
			startSlice: vi.fn(async (req) => ({ taskId: req.taskId, accepted: true as const })),
			getSliceStatus: vi.fn(async (taskId) => ({
				taskId,
				status: "completed" as const,
				probedCount: 16,
				matches: [
					{
						ip: "198.51.100.44",
						certNames: ["origin-victim.example"],
						certFingerprint256: "a".repeat(64),
						matchedKitHash: "b".repeat(64),
					},
				],
			})),
			socksFetchJson: vi.fn(async () => ({ status: 200, bodyText: "{}" })),
		};
		const originRecorder = createMockWorkflowStep({
			waitForEventImpl: async () => ({
				payload: {
					taskId: "slice-1",
					status: "completed",
					probedCount: 16,
					matches: [
						{
							ip: "198.51.100.44",
							certNames: ["origin-victim.example"],
							certFingerprint256: "a".repeat(64),
							matchedKitHash: "b".repeat(64),
						},
					],
				},
			}),
		});
		const originResult = await runOriginSweepWorkflow(
			{
				instanceId: `origin-${report.id.toString()}`,
				timestamp: new Date(),
				payload: {
					jobId: generateId().toString(),
					reportId: report.id.toString(),
					domain: "origin-victim.example",
					cidr: "198.51.100.0/28",
					expectedKitHashes: ["b".repeat(64)],
				},
			},
			originRecorder.step,
			testEnv,
			{ originProbe: originClient },
		);
		expect(originRecorder.sleeps.some((s) => s.duration.includes("16"))).toBe(true);
		expect(originClient.startSlice).toHaveBeenCalledTimes(1);
		expect(originResult.matchedIps).toEqual(["198.51.100.44"]);
	});
});
