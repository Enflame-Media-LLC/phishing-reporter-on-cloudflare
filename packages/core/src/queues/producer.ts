import type { AbuseRepo, EnqueueJobInput, Job } from "@phishing/db";
import {
	type CloudflareEnv,
	type JobType,
	type QueueJobMessage,
	type QueueTier,
	tierForJobType,
} from "@phishing/shared";

export { tierForJobType } from "@phishing/shared";

/** Cloudflare Queues maximum per-message delivery delay (12 hours). */
export const MAX_QUEUE_DELAY_SECONDS = 43_200;

export interface JobPolicyEntry {
	/** Passive monitoring jobs continue running even when the parent submission is retracted/canceled. */
	passive: boolean;
	/** Supplementary jobs must never flip a submitted parent abuse report into `failed` on exhaustion. */
	supplementary: boolean;
	/** Jobs that call OpenAI/LLM and must defer during a shared `CoordinatorLockDO` 429 cooldown. */
	llm: boolean;
	/** Cloudflare Workflow binding key when the job delegates to a durable Workflow. */
	workflow?:
		| "WEBSITE_VISIT_WORKFLOW"
		| "PROVIDER_PORTAL_WORKFLOW"
		| "FOLLOWUP_WORKFLOW"
		| "INVESTIGATION_WORKFLOW"
		| "ORIGIN_SWEEP_WORKFLOW";
}

export const JOB_POLICY: Readonly<Record<JobType, JobPolicyEntry>> = {
	analyze_email: { passive: false, supplementary: false, llm: true },
	resolve_report: { passive: false, supplementary: false, llm: true },
	monitor_provider_reply: { passive: true, supplementary: true, llm: false },
	classify_provider_reply: { passive: true, supplementary: false, llm: true },
	poll_provider_correspondence: { passive: true, supplementary: true, llm: false },
	find_provider_receipt: { passive: true, supplementary: true, llm: false },
	send_email: { passive: false, supplementary: false, llm: false },
	run_portal: { passive: false, supplementary: false, llm: true, workflow: "PROVIDER_PORTAL_WORKFLOW" },
	submit_provider: { passive: false, supplementary: false, llm: false, workflow: "PROVIDER_PORTAL_WORKFLOW" },
	investigate_report: { passive: false, supplementary: false, llm: true, workflow: "INVESTIGATION_WORKFLOW" },
	investigate_joined_case: { passive: false, supplementary: true, llm: true, workflow: "INVESTIGATION_WORKFLOW" },
	follow_up_provider_decision: { passive: false, supplementary: true, llm: true, workflow: "FOLLOWUP_WORKFLOW" },
	watch_redirector: { passive: true, supplementary: true, llm: false },
	report_host_move: { passive: false, supplementary: true, llm: false },
	escalate_target: { passive: false, supplementary: true, llm: true, workflow: "FOLLOWUP_WORKFLOW" },
	describe_campaign: { passive: true, supplementary: true, llm: true },
	send_brand_reports: { passive: false, supplementary: true, llm: false },
	discover_brand_channel: { passive: true, supplementary: true, llm: true },
	report_origin_host: { passive: false, supplementary: true, llm: false, workflow: "ORIGIN_SWEEP_WORKFLOW" },
	discover_origin_host: { passive: true, supplementary: true, llm: false, workflow: "ORIGIN_SWEEP_WORKFLOW" },
	link_campaign: { passive: true, supplementary: true, llm: false },
	share_campaign: { passive: false, supplementary: true, llm: false },
	search_campaign_kits: { passive: true, supplementary: true, llm: false },
	analyze_kit_sibling: { passive: true, supplementary: true, llm: true },
	check_site_liveness: { passive: true, supplementary: true, llm: false },
	visit_website: { passive: false, supplementary: false, llm: true, workflow: "WEBSITE_VISIT_WORKFLOW" },
	probe_collected_host: { passive: true, supplementary: true, llm: false },
	check_malware_proof: { passive: false, supplementary: false, llm: false },
	sweep_x_ads_repository: { passive: true, supplementary: true, llm: false },
	lookup_x_ads_for_case: { passive: true, supplementary: true, llm: false },
	nrd_ns_lookup_batch: { passive: true, supplementary: true, llm: false },
};

export function isLlmJobType(jobType: JobType): boolean {
	return JOB_POLICY[jobType].llm;
}

/**
 * Thrown when an external submission (email DATA / provider portal POST) failed with an
 * ambiguous outcome where replay could cause duplicate submissions. Must NEVER be retried.
 */
export class ProviderSubmissionUnknownExternalStateError extends Error {
	readonly retryable = false;
	readonly unknownExternalState = true;

	constructor(message: string) {
		super(message);
		this.name = "ProviderSubmissionUnknownExternalStateError";
	}
}

export function isNonRetryableError(err: unknown): boolean {
	if (err instanceof ProviderSubmissionUnknownExternalStateError) return true;
	if (
		typeof err === "object" &&
		err !== null &&
		"retryable" in err &&
		(err as { retryable?: unknown }).retryable === false
	) {
		return true;
	}
	return false;
}

export interface ProduceJobInput extends Omit<EnqueueJobInput, "nextAttemptAt"> {
	submissionId?: bigint | null;
	delaySeconds?: number;
}

export interface ProduceJobResult {
	job: Job;
	tier: QueueTier;
	dispatched: boolean;
	deferredInD1: boolean;
}

export async function dispatchToTierQueue(
	env: CloudflareEnv,
	message: QueueJobMessage,
	delaySeconds = 0,
): Promise<boolean> {
	const sendOpts = delaySeconds > 0 ? { delaySeconds: Math.floor(delaySeconds) } : undefined;
	if (message.tier === "visit") {
		if (!env.VISIT_QUEUE) return false;
		await env.VISIT_QUEUE.send(message, sendOpts);
		return true;
	}
	if (message.tier === "bulk") {
		if (!env.BULK_QUEUE) return false;
		await env.BULK_QUEUE.send(message, sendOpts);
		return true;
	}
	if (!env.PRIORITY_QUEUE) return false;
	await env.PRIORITY_QUEUE.send(message, sendOpts);
	return true;
}

/**
 * Unified Queue producer:
 * - Persists an idempotent D1 `jobs` row first.
 * - If `delaySeconds <= 43_200` (12h Cloudflare Queues cap), dispatches an ID-only message to the target Queue.
 * - If `delaySeconds > 43_200`, keeps `status = "queued"` with `nextAttemptAt` in D1 so the 5-min Cron sweeps it when due.
 */
export async function enqueueJob(
	env: CloudflareEnv,
	abuseRepo: AbuseRepo,
	input: ProduceJobInput,
): Promise<ProduceJobResult> {
	const now = input.now ?? new Date();
	const delaySeconds = Math.max(0, Math.floor(input.delaySeconds ?? 0));
	const nextAttemptAt = new Date(now.getTime() + delaySeconds * 1000);
	const tier = tierForJobType(input.jobType);

	const job = await abuseRepo.enqueueJob({
		...input,
		nextAttemptAt,
		now,
	});

	if (delaySeconds > MAX_QUEUE_DELAY_SECONDS) {
		return {
			job,
			tier,
			dispatched: false,
			deferredInD1: true,
		};
	}

	const message: QueueJobMessage = {
		jobId: job.id.toString(),
		jobType: job.jobType,
		tier,
		...(job.reportId ? { reportId: job.reportId.toString() } : {}),
		...(job.routeId ? { routeId: job.routeId.toString() } : {}),
		...(input.submissionId ? { submissionId: input.submissionId.toString() } : {}),
	};

	const dispatched = await dispatchToTierQueue(env, message, delaySeconds);
	return {
		job,
		tier,
		dispatched,
		deferredInD1: !dispatched,
	};
}
