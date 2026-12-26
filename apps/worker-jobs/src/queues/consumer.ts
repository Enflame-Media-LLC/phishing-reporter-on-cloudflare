import { type CoreRuntime, llmRateLimitRetryAfterMs, runWithCoreRuntime } from "@phishing/core";
import {
	isLlmJobType,
	isNonRetryableError,
	JOB_POLICY,
	ProviderSubmissionUnknownExternalStateError,
} from "@phishing/core/queues";
import { type Job, jobs } from "@phishing/db";
import {
	type CloudflareEnv,
	parseId,
	type QueueJobMessage,
	QueueJobMessageSchema,
	tierForJobType,
} from "@phishing/shared";
import { eq } from "drizzle-orm";
import { buildJobsCoreRuntime, getSharedLlmCooldownUntil, reportSharedLlmCooldown } from "../runtime";
import { executeBulkJob } from "./handlers/bulk";
import { handleDeadLetterBatch } from "./handlers/dlq";
import { executePriorityJob } from "./handlers/priority";
import { executeVisitJob } from "./handlers/visit";

export interface QueueConsumerHooks {
	/** Optional override for inline job execution in tests. */
	executeInline?: (job: Job, runtime: CoreRuntime, env: CloudflareEnv) => Promise<void>;
}

async function withdrawnJobReason(job: Job, runtime: CoreRuntime): Promise<string | null> {
	if (JOB_POLICY[job.jobType].passive) return null;

	if (job.reportId) {
		const report = await runtime.repos.abuse.getReport(job.reportId);
		if (report?.status === "canceled") return "report_canceled";
		if (report?.submissionId) {
			const sub = await runtime.repos.submissions.get(report.submissionId);
			if (sub?.status === "retracted") return "submission_retracted";
		}
	}

	const payloadSubId = typeof job.payload?.submissionId === "string" ? parseId(job.payload.submissionId) : undefined;
	if (payloadSubId !== undefined) {
		const sub = await runtime.repos.submissions.get(payloadSubId);
		if (sub?.status === "retracted") return "submission_retracted";
	}

	return null;
}

export async function handleQueueBatch(
	batch: MessageBatch<QueueJobMessage>,
	env: CloudflareEnv,
	hooks: QueueConsumerHooks = {},
): Promise<void> {
	const runtime = buildJobsCoreRuntime(env);

	await runWithCoreRuntime(runtime, async () => {
		if (batch.queue.includes("dead-letter")) {
			await handleDeadLetterBatch(batch, runtime);
			return;
		}

		for (const msg of batch.messages) {
			const parsed = QueueJobMessageSchema.safeParse(msg.body);
			if (!parsed.success) {
				msg.ack();
				continue;
			}

			const jobId = parseId(parsed.data.jobId);
			if (jobId === undefined) {
				msg.ack();
				continue;
			}

			const job = await runtime.repos.abuse.getJob(jobId);
			if (!job || job.status === "completed" || job.status === "unknown_external_state") {
				msg.ack();
				continue;
			}

			// 1. Withdrawn check (drops non-passive jobs; preserves passive jobs!)
			const withdrawn = await withdrawnJobReason(job, runtime);
			if (withdrawn) {
				await runtime.db
					.update(jobs)
					.set({ status: "completed", lastError: withdrawn, updatedAt: new Date() })
					.where(eq(jobs.id, job.id));
				msg.ack();
				continue;
			}

			// 2. Shared LLM 429 cooldown check via CoordinatorLockDO
			if (isLlmJobType(job.jobType)) {
				const cooldownUntil = await getSharedLlmCooldownUntil(env);
				const remainingMs = cooldownUntil - Date.now();
				if (remainingMs > 0) {
					msg.retry({ delaySeconds: Math.min(300, Math.max(1, Math.ceil(remainingMs / 1000))) });
					continue;
				}
			}

			// 3. Atomic D1 claim before executing side effects
			const claimed = await runtime.repos.abuse.claimJob(job.id, `queue:${batch.queue}:${msg.id}`, 120_000);
			if (!claimed.transitioned) {
				msg.ack();
				continue;
			}

			try {
				if (hooks.executeInline) {
					await hooks.executeInline(job, runtime, env);
				} else {
					const tier = tierForJobType(job.jobType);
					if (tier === "visit") {
						const visitRes = await executeVisitJob(job, runtime, env);
						if (visitRes.deferredSeconds) {
							await runtime.db
								.update(jobs)
								.set({ status: "queued", leaseOwner: null, leaseExpiresAt: null, updatedAt: new Date() })
								.where(eq(jobs.id, job.id));
							msg.retry({ delaySeconds: visitRes.deferredSeconds });
							continue;
						}
					} else if (tier === "bulk") {
						await executeBulkJob(job, runtime, env);
					} else {
						await executePriorityJob(job, runtime, env);
					}
				}

				await runtime.db
					.update(jobs)
					.set({ status: "completed", leaseOwner: null, leaseExpiresAt: null, updatedAt: new Date() })
					.where(eq(jobs.id, job.id));
				msg.ack();
			} catch (err) {
				const now = new Date();
				const errMsg = err instanceof Error ? err.message : String(err);

				// Review Focus #2: NEVER retry unknown_external_state or explicit retryable=false errors!
				if (err instanceof ProviderSubmissionUnknownExternalStateError) {
					await runtime.db
						.update(jobs)
						.set({
							status: "unknown_external_state",
							unknownExternalState: true,
							lastError: errMsg.slice(0, 500),
							leaseOwner: null,
							leaseExpiresAt: null,
							updatedAt: now,
						})
						.where(eq(jobs.id, job.id));
					msg.ack();
					continue;
				}

				if (isNonRetryableError(err)) {
					await runtime.db
						.update(jobs)
						.set({
							status: "failed",
							lastError: errMsg.slice(0, 500),
							leaseOwner: null,
							leaseExpiresAt: null,
							updatedAt: now,
						})
						.where(eq(jobs.id, job.id));
					msg.ack();
					continue;
				}

				// Propagate LLM 429 cooldown across isolates
				const retryAfterMs = llmRateLimitRetryAfterMs(err);
				if (retryAfterMs !== undefined) {
					await reportSharedLlmCooldown(env, retryAfterMs);
				}

				const delaySeconds = Math.min(300, Math.max(5, Math.ceil((retryAfterMs ?? 15_000) / 1000)));
				await runtime.db
					.update(jobs)
					.set({
						status: "queued",
						lastError: errMsg.slice(0, 500),
						leaseOwner: null,
						leaseExpiresAt: null,
						updatedAt: now,
					})
					.where(eq(jobs.id, job.id));
				msg.retry({ delaySeconds });
			}
		}
	});
}
