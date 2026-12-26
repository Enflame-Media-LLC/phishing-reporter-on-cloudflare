import type { CoreRuntime } from "@phishing/core";
import { JOB_POLICY } from "@phishing/core/queues";
import { jobs } from "@phishing/db";
import { parseId, type QueueJobMessage, QueueJobMessageSchema } from "@phishing/shared";
import { eq } from "drizzle-orm";

/**
 * Settles exhausted poison messages from `psh-dead-letter-queue`:
 * - Marks the D1 `jobs` row as `failed` (`retry_exhausted`) unless already `unknown_external_state`.
 * - Respects `JOB_POLICY[jobType].supplementary` so supplementary job failures NEVER mark a submitted parent report `failed`.
 */
export async function handleDeadLetterBatch(batch: MessageBatch<QueueJobMessage>, runtime: CoreRuntime): Promise<void> {
	const now = new Date();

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

		const existing = await runtime.repos.abuse.getJob(jobId);
		if (!existing) {
			msg.ack();
			continue;
		}

		// Never overwrite unknown_external_state with a generic failed state.
		if (existing.status !== "unknown_external_state" && existing.status !== "completed") {
			await runtime.db
				.update(jobs)
				.set({
					status: "failed",
					lastError: existing.lastError ?? "retry_exhausted",
					updatedAt: now,
				})
				.where(eq(jobs.id, jobId));
		}

		const policy = JOB_POLICY[existing.jobType];
		if (existing.reportId) {
			await runtime.repos.abuse.appendEvent({
				reportId: existing.reportId,
				routeId: existing.routeId ?? undefined,
				jobId: existing.id,
				eventType: "job.dlq_exhausted",
				data: { jobType: existing.jobType, supplementary: policy.supplementary },
				now,
			});

			if (!policy.supplementary && existing.status !== "unknown_external_state") {
				const report = await runtime.repos.abuse.getReport(existing.reportId);
				if (report && report.status !== "submitted" && report.status !== "canceled") {
					await runtime.repos.abuse.transitionReportStatus({
						reportId: report.id,
						fromStatuses: [report.status],
						toStatus: "failed",
						now,
					});
				}
			}
		}

		msg.ack();
	}
}
