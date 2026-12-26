import { env } from "cloudflare:test";
import { enqueueJob, ProviderSubmissionUnknownExternalStateError } from "@phishing/core/queues";
import {
	createAbuseRepo,
	createD1Db,
	createSubmissionsRepo,
	jobs,
	MemoryDistributedLock,
	R2BlobStore,
} from "@phishing/db";
import { applyD1Migrations } from "@phishing/db/test-helpers";
import type { CloudflareEnv, QueueJobMessage } from "@phishing/shared";
import { generateId } from "@phishing/shared";
import { eq } from "drizzle-orm";
import { beforeAll, describe, expect, it, vi } from "vitest";
import { handleQueueBatch } from "./consumer";

function makeBatch(queueName: string, messages: QueueJobMessage[]) {
	const acked: string[] = [];
	const retried: Array<{ jobId: string; delaySeconds?: number }> = [];
	const batch = {
		queue: queueName,
		messages: messages.map((body, idx) => ({
			id: `msg-${idx}`,
			timestamp: new Date(),
			body,
			attempts: 1,
			ack: vi.fn(() => {
				acked.push(body.jobId);
			}),
			retry: vi.fn((opts?: { delaySeconds?: number }) => {
				retried.push({ jobId: body.jobId, delaySeconds: opts?.delaySeconds });
			}),
		})),
		ackAll: vi.fn(),
		retryAll: vi.fn(),
	} as unknown as MessageBatch<QueueJobMessage>;
	return { batch, acked, retried };
}

describe("Task 16 (PSH-16): Lean 4-Queue Cloudflare Queues producer, consumers & DLQ", () => {
	beforeAll(async () => {
		const base = env as unknown as CloudflareEnv;
		await applyD1Migrations(base.DB);
	});

	it("routes jobs to priority/bulk/visit queues and defers > 43,200s delays in D1 without calling queue.send", async () => {
		const base = env as unknown as CloudflareEnv;
		const db = createD1Db(base.DB);
		const blobs = new R2BlobStore(base.ARTIFACTS_BUCKET);
		const locks = new MemoryDistributedLock();
		const abuseRepo = createAbuseRepo({ db, blobs, locks });

		const sendPriority = vi.fn(async () => {});
		const sendBulk = vi.fn(async () => {});
		const sendVisit = vi.fn(async () => {});
		const testEnv: CloudflareEnv = {
			...base,
			PRIORITY_QUEUE: { send: sendPriority, sendBatch: vi.fn() } as unknown as Queue<QueueJobMessage>,
			BULK_QUEUE: { send: sendBulk, sendBatch: vi.fn() } as unknown as Queue<QueueJobMessage>,
			VISIT_QUEUE: { send: sendVisit, sendBatch: vi.fn() } as unknown as Queue<QueueJobMessage>,
		};

		// Immediate priority dispatch
		const pRes = await enqueueJob(testEnv, abuseRepo, {
			jobType: "resolve_report",
			dedupeKey: `p-${generateId().toString()}`,
		});
		expect(pRes.dispatched).toBe(true);
		expect(pRes.tier).toBe("priority");
		expect(sendPriority).toHaveBeenCalledTimes(1);

		// Delayed <= 43,200s bulk dispatch
		const bRes = await enqueueJob(testEnv, abuseRepo, {
			jobType: "check_site_liveness",
			delaySeconds: 300,
			dedupeKey: `b-${generateId().toString()}`,
		});
		expect(bRes.dispatched).toBe(true);
		expect(sendBulk).toHaveBeenCalledTimes(1);

		// Delayed > 43,200s (e.g., 48 hours = 172,800s): deferred in D1 ONLY (0 queue.send calls!)
		const deferred = await enqueueJob(testEnv, abuseRepo, {
			jobType: "follow_up_provider_decision",
			delaySeconds: 172_800,
			dedupeKey: `defer-${generateId().toString()}`,
		});
		expect(deferred.dispatched).toBe(false);
		expect(deferred.deferredInD1).toBe(true);
		expect(sendBulk).toHaveBeenCalledTimes(1);
		const [row] = await db.select().from(jobs).where(eq(jobs.id, deferred.job.id));
		expect(row?.status).toBe("queued");
		expect(row!.nextAttemptAt.getTime()).toBeGreaterThan(Date.now() + 100_000_000);
	});

	it("drops withdrawn non-passive jobs, preserves passive jobs, defers LLM jobs during 429 cooldown, never retries unknown_external_state, and isolates supplementary DLQ failures", async () => {
		const base = env as unknown as CloudflareEnv;
		const db = createD1Db(base.DB);
		const blobs = new R2BlobStore(base.ARTIFACTS_BUCKET);
		const locks = new MemoryDistributedLock();
		const submissionsRepo = createSubmissionsRepo({ db, blobs });
		const abuseRepo = createAbuseRepo({ db, blobs, locks });

		// Create a retracted submission + canceled report
		const retractedSub = await submissionsRepo.create({
			kind: "website",
			dedupeKey: `withdrawn-${generateId().toString()}`,
			status: "retracted",
			data: { kind: "website", website: { url: "https://retracted.example" } },
		});
		const { report: retractedReport } = await abuseRepo.createReportWithTargets({
			submissionId: retractedSub.id,
			trackingTokenHash: `t-${generateId().toString()}`,
			requestPayloadHash: "h",
			allegationCategory: "phishing",
			description: "Retracted",
			status: "canceled",
			targets: [
				{
					ordinal: 0,
					originalInput: "https://retracted.example",
					originalInputs: ["https://retracted.example"],
					normalizedTarget: "retracted.example",
					targetType: "domain",
				},
			],
		});

		const withdrawnSendJob = await abuseRepo.enqueueJob({
			jobType: "send_email",
			reportId: retractedReport.id,
			dedupeKey: `wd-send-${generateId().toString()}`,
		});
		const passiveLivenessJob = await abuseRepo.enqueueJob({
			jobType: "check_site_liveness",
			reportId: retractedReport.id,
			dedupeKey: `wd-live-${generateId().toString()}`,
		});

		const executedTypes: string[] = [];
		const { batch: wdBatch, acked: wdAcked } = makeBatch("psh-priority-queue", [
			{
				jobId: withdrawnSendJob.id.toString(),
				jobType: "send_email",
				tier: "priority",
				reportId: retractedReport.id.toString(),
			},
			{
				jobId: passiveLivenessJob.id.toString(),
				jobType: "check_site_liveness",
				tier: "bulk",
				reportId: retractedReport.id.toString(),
			},
		]);

		await handleQueueBatch(wdBatch, base, {
			executeInline: async (job) => {
				executedTypes.push(job.jobType);
			},
		});
		expect(wdAcked).toHaveLength(2);
		expect(executedTypes).toEqual(["check_site_liveness"]); // send_email was dropped; passive check_site_liveness ran!

		// LLM 429 cooldown deferral via CoordinatorLockDO
		const llmJob = await abuseRepo.enqueueJob({
			jobType: "analyze_email",
			dedupeKey: `llm-${generateId().toString()}`,
		});
		const cooldownUntil = Date.now() + 45_000;
		const cooldownEnv: CloudflareEnv = {
			...base,
			COORDINATOR_LOCK_DO: {
				idFromName: () => ({}) as DurableObjectId,
				get: () =>
					({
						fetch: async () => Response.json({ cooldownUntil }),
					}) as unknown as DurableObjectStub,
			} as unknown as DurableObjectNamespace,
		};
		const { batch: llmBatch, retried: llmRetried } = makeBatch("psh-priority-queue", [
			{ jobId: llmJob.id.toString(), jobType: "analyze_email", tier: "priority" },
		]);
		await handleQueueBatch(llmBatch, cooldownEnv, {
			executeInline: async () => {
				throw new Error("Should not execute during cooldown");
			},
		});
		expect(llmRetried).toHaveLength(1);
		expect(llmRetried[0]!.delaySeconds).toBeGreaterThanOrEqual(1);

		// ProviderSubmissionUnknownExternalStateError -> ack() immediately (NEVER retry!), D1 status = unknown_external_state
		const unknownJob = await abuseRepo.enqueueJob({
			jobType: "send_email",
			dedupeKey: `unk-${generateId().toString()}`,
		});
		const {
			batch: unkBatch,
			acked: unkAcked,
			retried: unkRetried,
		} = makeBatch("psh-priority-queue", [{ jobId: unknownJob.id.toString(), jobType: "send_email", tier: "priority" }]);
		await handleQueueBatch(unkBatch, base, {
			executeInline: async () => {
				throw new ProviderSubmissionUnknownExternalStateError("Connection reset after DATA");
			},
		});
		expect(unkAcked).toEqual([unknownJob.id.toString()]);
		expect(unkRetried).toHaveLength(0);
		const [unkRow] = await db.select().from(jobs).where(eq(jobs.id, unknownJob.id));
		expect(unkRow?.status).toBe("unknown_external_state");
		expect(unkRow?.unknownExternalState).toBe(true);

		// DLQ supplementary isolation: supplementary job failure MUST NOT flip submitted parent report to failed!
		const { report: submittedReport } = await abuseRepo.createReportWithTargets({
			trackingTokenHash: `s-${generateId().toString()}`,
			requestPayloadHash: "h2",
			allegationCategory: "phishing",
			description: "Submitted report",
			status: "submitted",
			targets: [
				{
					ordinal: 0,
					originalInput: "https://sub.example",
					originalInputs: ["https://sub.example"],
					normalizedTarget: "sub.example",
					targetType: "domain",
				},
			],
		});
		const suppJob = await abuseRepo.enqueueJob({
			jobType: "describe_campaign",
			reportId: submittedReport.id,
			dedupeKey: `supp-${generateId().toString()}`,
		});
		const { batch: dlqBatch, acked: dlqAcked } = makeBatch("psh-dead-letter-queue", [
			{
				jobId: suppJob.id.toString(),
				jobType: "describe_campaign",
				tier: "bulk",
				reportId: submittedReport.id.toString(),
			},
		]);
		await handleQueueBatch(dlqBatch, base);
		expect(dlqAcked).toEqual([suppJob.id.toString()]);
		const reloadedReport = await abuseRepo.getReport(submittedReport.id);
		expect(reloadedReport?.status).toBe("submitted");
	});
});
