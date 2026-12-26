import { z } from "zod";

import { isId } from "./ids";

/**
 * 3 lean Cloudflare Queue tiers isolating urgent reporting, high-volume bulk work,
 * and browser-lease-bounded site visits (plus a shared DLQ).
 */
export const QUEUE_TIERS = ["priority", "bulk", "visit"] as const;
export type QueueTier = (typeof QUEUE_TIERS)[number];

export const QUEUE_NAMES = {
	priority: "psh-priority-queue",
	bulk: "psh-bulk-queue",
	visit: "psh-visit-queue",
	dlq: "psh-dead-letter-queue",
} as const;

export const JOB_TYPES = [
	"analyze_email",
	"resolve_report",
	"monitor_provider_reply",
	"classify_provider_reply",
	"poll_provider_correspondence",
	"find_provider_receipt",
	"send_email",
	"run_portal",
	"submit_provider",
	"investigate_report",
	"investigate_joined_case",
	"follow_up_provider_decision",
	"watch_redirector",
	"report_host_move",
	"escalate_target",
	"describe_campaign",
	"send_brand_reports",
	"discover_brand_channel",
	"report_origin_host",
	"discover_origin_host",
	"link_campaign",
	"share_campaign",
	"search_campaign_kits",
	"analyze_kit_sibling",
	"check_site_liveness",
	"visit_website",
	"probe_collected_host",
	"check_malware_proof",
	"sweep_x_ads_repository",
	"lookup_x_ads_for_case",
	"nrd_ns_lookup_batch",
] as const;

export type JobType = (typeof JOB_TYPES)[number];

const JOB_TYPE_TIER: Readonly<Record<JobType, QueueTier>> = {
	analyze_email: "priority",
	resolve_report: "priority",
	monitor_provider_reply: "priority",
	classify_provider_reply: "priority",
	poll_provider_correspondence: "priority",
	find_provider_receipt: "priority",
	send_email: "priority",
	run_portal: "priority",
	submit_provider: "priority",
	investigate_report: "priority",
	investigate_joined_case: "priority",
	report_host_move: "priority",
	link_campaign: "priority",
	share_campaign: "priority",
	check_malware_proof: "priority",
	follow_up_provider_decision: "bulk",
	watch_redirector: "bulk",
	escalate_target: "bulk",
	describe_campaign: "bulk",
	send_brand_reports: "bulk",
	discover_brand_channel: "bulk",
	report_origin_host: "bulk",
	discover_origin_host: "bulk",
	search_campaign_kits: "bulk",
	analyze_kit_sibling: "bulk",
	check_site_liveness: "bulk",
	probe_collected_host: "bulk",
	sweep_x_ads_repository: "bulk",
	lookup_x_ads_for_case: "bulk",
	nrd_ns_lookup_batch: "bulk",
	visit_website: "visit",
};

export function tierForJobType(jobType: JobType): QueueTier {
	return JOB_TYPE_TIER[jobType];
}

export const SnowflakeIdStringSchema = z.string().refine(isId, {
	message: "Expected a valid decimal 64-bit Snowflake ID.",
});

/** Minimal ID-only Queue payload (never contains secrets, raw emails, or PII). */
export const QueueJobMessageSchema = z
	.object({
		jobId: SnowflakeIdStringSchema,
		jobType: z.enum(JOB_TYPES),
		tier: z.enum(QUEUE_TIERS),
		reportId: SnowflakeIdStringSchema.optional(),
		routeId: SnowflakeIdStringSchema.optional(),
		submissionId: SnowflakeIdStringSchema.optional(),
		attempt: z.number().int().nonnegative().optional(),
	})
	.strict();

export type QueueJobMessage = z.infer<typeof QueueJobMessageSchema>;
