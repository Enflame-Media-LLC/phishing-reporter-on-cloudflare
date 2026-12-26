import type { CoreRuntime } from "@phishing/core";
import type { Job } from "@phishing/db";
import type { CloudflareEnv } from "@phishing/shared";

export async function executeVisitJob(
	job: Job,
	_runtime: CoreRuntime,
	env: CloudflareEnv,
): Promise<{ deferredSeconds?: number }> {
	const payload = (job.payload ?? {}) as { submissionId?: string; reporterKey?: string };
	const slotKey = payload.reporterKey ?? "anonymous";

	// Enforce per-reporter fair-share visit slot via CoordinatorLockDO before launching WebsiteVisitWorkflow.
	if (env.COORDINATOR_LOCK_DO) {
		const stub = env.COORDINATOR_LOCK_DO.get(env.COORDINATOR_LOCK_DO.idFromName("pool:global"));
		const res = await stub.fetch("https://coordinator-lock/slots/claim", {
			method: "POST",
			headers: { "content-type": "application/json" },
			body: JSON.stringify({
				pool: "visit",
				slotId: job.id.toString(),
				ownerKey: slotKey,
				maxGlobal: 3,
				maxPerOwner: 1,
				ttlMs: 300_000,
			}),
		});
		if (res.ok) {
			const claim = await res.json<{ granted?: boolean; retryAfterMs?: number }>();
			if (claim.granted === false) {
				return { deferredSeconds: Math.max(10, Math.ceil((claim.retryAfterMs ?? 15_000) / 1000)) };
			}
		}
	}

	if (env.WEBSITE_VISIT_WORKFLOW) {
		await env.WEBSITE_VISIT_WORKFLOW.create({
			id: `visit-${job.id.toString()}`,
			params: {
				jobId: job.id.toString(),
				submissionId: payload.submissionId ?? null,
				reporterKey: slotKey,
			},
		});
	}

	return {};
}
