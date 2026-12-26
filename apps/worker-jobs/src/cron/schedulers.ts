import type { CoreRuntime } from "@phishing/core";
import { dispatchToTierQueue } from "@phishing/core/queues";
import { jobs } from "@phishing/db";
import { type CloudflareEnv, tierForJobType } from "@phishing/shared";
import { and, eq, lte } from "drizzle-orm";

export interface SchedulerTickResult {
	deferredJobsDispatched: number;
	staleEmailsFailed: number;
}

/**
 * Sweeps due `> 12h` deferred D1 `jobs` (`status = "queued"` AND `nextAttemptAt <= now`)
 * onto `PRIORITY_QUEUE`, `BULK_QUEUE`, or `VISIT_QUEUE`, and fails stale queued emails.
 */
export async function runPeriodicSchedulers(
	runtime: CoreRuntime,
	env: CloudflareEnv,
	now: Date = new Date(),
): Promise<SchedulerTickResult> {
	const dueJobs = await runtime.db
		.select()
		.from(jobs)
		.where(and(eq(jobs.status, "queued"), lte(jobs.nextAttemptAt, now)))
		.limit(100);

	let deferredJobsDispatched = 0;
	for (const job of dueJobs) {
		const tier = tierForJobType(job.jobType);
		const sent = await dispatchToTierQueue(env, {
			jobId: job.id.toString(),
			jobType: job.jobType,
			tier,
			...(job.reportId ? { reportId: job.reportId.toString() } : {}),
			...(job.routeId ? { routeId: job.routeId.toString() } : {}),
		});
		if (sent) deferredJobsDispatched++;
	}

	const staleCutoff = new Date(now.getTime() - 30 * 60_000);
	const staleEmailsFailed = await runtime.repos.submissions.failStaleQueuedEmails(
		staleCutoff,
		"Timed out waiting in queue.",
		now,
	);

	return {
		deferredJobsDispatched,
		staleEmailsFailed,
	};
}
