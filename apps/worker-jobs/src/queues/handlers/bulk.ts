import type { CoreRuntime } from "@phishing/core";
import { JOB_POLICY } from "@phishing/core/queues";
import type { Job } from "@phishing/db";
import type { CloudflareEnv } from "@phishing/shared";

export const MAX_NRD_DOMAINS_PER_MESSAGE = 25;

export async function executeBulkJob(job: Job, runtime: CoreRuntime, env: CloudflareEnv): Promise<void> {
	const policy = JOB_POLICY[job.jobType];

	if (policy.workflow === "FOLLOWUP_WORKFLOW" && env.FOLLOWUP_WORKFLOW) {
		await env.FOLLOWUP_WORKFLOW.create({
			id: `followup-${job.id.toString()}`,
			params: {
				jobId: job.id.toString(),
				jobType: job.jobType,
				reportId: job.reportId?.toString() ?? null,
				routeId: job.routeId?.toString() ?? null,
			},
		});
		return;
	}
	if (policy.workflow === "ORIGIN_SWEEP_WORKFLOW" && env.ORIGIN_SWEEP_WORKFLOW) {
		await env.ORIGIN_SWEEP_WORKFLOW.create({
			id: `origin-${job.id.toString()}`,
			params: {
				jobId: job.id.toString(),
				jobType: job.jobType,
				reportId: job.reportId?.toString() ?? null,
			},
		});
		return;
	}

	// Bounded NRD NS-pair DoH lookup batch (<= 25 domains/message * max_batch_size 5 = <= 125 subrequests max!)
	if (job.jobType === "nrd_ns_lookup_batch") {
		const payload = (job.payload ?? {}) as { domains?: string[] };
		const domains = (payload.domains ?? []).slice(0, MAX_NRD_DOMAINS_PER_MESSAGE);
		for (const domain of domains) {
			await runtime.dns.resolveNs(domain).catch(() => []);
		}
		return;
	}

	if (job.reportId) {
		await runtime.repos.abuse.appendEvent({
			reportId: job.reportId,
			routeId: job.routeId ?? undefined,
			jobId: job.id,
			eventType: `job.${job.jobType}.executed`,
			data: { tier: "bulk" },
		});
	}
}
