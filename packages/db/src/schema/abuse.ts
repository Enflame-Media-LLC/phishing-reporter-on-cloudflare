import { type InferSelectModel, sql } from "drizzle-orm";
import { index, int, sqliteTable, text, uniqueIndex } from "drizzle-orm/sqlite-core";
import { d1Integer, d1SnowflakeId, d1Timestamp } from "../types";
import { campaigns } from "./campaign";
import { submissions } from "./submissions";

export const abuseReportStatuses = [
	"investigating",
	"awaiting_malware_proof",
	"accepted",
	"resolving",
	"verifying",
	"queued",
	"running",
	"waiting_provider",
	"partially_submitted",
	"submitted",
	"insufficient_evidence",
	"no_route",
	"failed",
	"needs_human",
	"canceled",
] as const;
export type AbuseReportStatus = (typeof abuseReportStatuses)[number];

export const abuseTargetTypes = ["domain", "ip", "email", "service_account", "campaign"] as const;
export type AbuseTargetType = (typeof abuseTargetTypes)[number];

export const abuseTargetStatuses = ["pending", "resolved", "no_route", "failed"] as const;
export type AbuseTargetStatus = (typeof abuseTargetStatuses)[number];

export const abuseRouteTypes = ["email", "provider_submission", "manual_unroutable"] as const;
export type AbuseRouteType = (typeof abuseRouteTypes)[number];

export const abuseRouteStatuses = [
	"awaiting_approval",
	"discarded",
	"resolving",
	"verified",
	"queued",
	"running",
	"submitted",
	"awaiting_provider_reply",
	"escalating_to_portal",
	"acknowledged",
	"provider_rejected",
	"delivery_failed",
	"insufficient_evidence",
	"no_route",
	"failed",
	"needs_human",
	"unknown_external_state",
	"canceled",
] as const;
export type AbuseRouteStatus = (typeof abuseRouteStatuses)[number];

export const abuseRunStatuses = [
	"pending",
	"starting",
	"task_started",
	"submission_started",
	"running",
	"delivered",
	"completed",
	"failed",
	"unknown_external_state",
	"canceled",
] as const;
export type AbuseRunStatus = (typeof abuseRunStatuses)[number];

export const jobStatuses = ["queued", "running", "completed", "failed", "unknown_external_state"] as const;
export type JobStatus = (typeof jobStatuses)[number];

export const jobTypes = [
	"resolve_report",
	"send_email",
	"monitor_provider_reply",
	"run_portal",
	"submit_provider",
	"classify_provider_reply",
	"poll_provider_correspondence",
	"find_provider_receipt",
	"investigate_report",
	"investigate_joined_case",
	"follow_up_provider_decision",
	"report_origin_host",
	"discover_origin_host",
	"search_campaign_kits",
	"analyze_kit_sibling",
	"watch_redirector",
	"link_campaign",
	"describe_campaign",
	"send_brand_reports",
	"discover_brand_channel",
	"share_campaign",
	"check_site_liveness",
	"report_host_move",
	"escalate_target",
	"visit_website",
	"analyze_email",
	"probe_collected_host",
	"check_malware_proof",
	"sweep_x_ads_repository",
	"lookup_x_ads_for_case",
	"nrd_ns_lookup_batch",
] as const;
export type JobType = (typeof jobTypes)[number];

export const abuseMailDirections = ["outbound", "inbound"] as const;
export type AbuseMailDirection = (typeof abuseMailDirections)[number];

export const abuseMailClassifications = [
	"acknowledged",
	"action_taken",
	"not_monitored",
	"needs_more_information",
	"rejected",
	"bounce",
	"relay_refused",
	"ambiguous",
] as const;
export type AbuseMailClassification = (typeof abuseMailClassifications)[number];

export const abuseReports = sqliteTable(
	"abuse_reports",
	{
		id: d1SnowflakeId("id").primaryKey(),
		submissionId: d1SnowflakeId("submission_id").references(() => submissions.id, { onDelete: "cascade" }),
		campaignId: d1SnowflakeId("campaign_id").references(() => campaigns.id, { onDelete: "cascade" }),
		trackingTokenHash: text("tracking_token_hash").notNull(),
		idempotencyKey: text("idempotency_key"),
		requestPayloadHash: text("request_payload_hash").notNull(),
		allegationCategory: text("allegation_category").notNull(),
		description: text("description").notNull(),
		legalBrandUrl: text("legal_brand_url"),
		reportedUserAgent: text("reported_user_agent"),
		reporterName: text("reporter_name"),
		reporterContactEmail: text("reporter_contact_email"),
		status: text("status", { enum: abuseReportStatuses }).notNull().default("accepted"),
		requesterIp: text("requester_ip"),
		requesterCountry: text("requester_country"),
		requesterHeaders: text("requester_headers", { mode: "json" }).$type<Record<string, string>>(),
		createdAt: d1Timestamp("created_at")
			.notNull()
			.default(sql`(unixepoch() * 1000)`),
		updatedAt: d1Timestamp("updated_at")
			.notNull()
			.default(sql`(unixepoch() * 1000)`),
	},
	(table) => [
		uniqueIndex("abuse_reports_tracking_token_hash_unique").on(table.trackingTokenHash),
		uniqueIndex("abuse_reports_idempotency_key_unique").on(table.idempotencyKey),
		index("abuse_reports_submission_idx").on(table.submissionId),
		uniqueIndex("abuse_reports_campaign_unique").on(table.campaignId),
		index("abuse_reports_status_updated_idx").on(table.status, table.updatedAt),
		index("abuse_reports_created_id_desc_idx").on(sql`${table.createdAt} DESC`, sql`${table.id} DESC`),
	],
);

export const abuseReportCaseRoles = ["primary", "derived"] as const;
export type AbuseReportCaseRole = (typeof abuseReportCaseRoles)[number];

export const abuseReportCases = sqliteTable(
	"abuse_report_cases",
	{
		id: d1SnowflakeId("id").primaryKey(),
		reportId: d1SnowflakeId("report_id")
			.notNull()
			.references(() => abuseReports.id, { onDelete: "cascade" }),
		submissionId: d1SnowflakeId("submission_id")
			.notNull()
			.references(() => submissions.id, { onDelete: "cascade" }),
		role: text("role", { enum: abuseReportCaseRoles }).notNull().default("primary"),
		createdAt: d1Timestamp("created_at")
			.notNull()
			.default(sql`(unixepoch() * 1000)`),
	},
	(table) => [
		uniqueIndex("abuse_report_cases_report_submission_unique").on(table.reportId, table.submissionId),
		index("abuse_report_cases_submission_idx").on(table.submissionId),
	],
);

export const abuseTargets = sqliteTable(
	"abuse_targets",
	{
		id: d1SnowflakeId("id").primaryKey(),
		reportId: d1SnowflakeId("report_id")
			.notNull()
			.references(() => abuseReports.id, { onDelete: "cascade" }),
		ordinal: d1Integer("ordinal").notNull(),
		originalInput: text("original_input").notNull(),
		originalInputs: text("original_inputs", { mode: "json" }).$type<string[]>().notNull(),
		normalizedTarget: text("normalized_target").notNull(),
		targetType: text("target_type", { enum: abuseTargetTypes }).notNull(),
		observedUrls: text("observed_urls", { mode: "json" })
			.$type<string[]>()
			.notNull()
			.default(sql`'[]'`),
		resolutionStatus: text("resolution_status", { enum: abuseTargetStatuses }).notNull().default("pending"),
		resolverSnapshot: text("resolver_snapshot", { mode: "json" }).$type<Record<string, unknown>>(),
		disposition: text("disposition"),
		createdAt: d1Timestamp("created_at")
			.notNull()
			.default(sql`(unixepoch() * 1000)`),
		updatedAt: d1Timestamp("updated_at")
			.notNull()
			.default(sql`(unixepoch() * 1000)`),
	},
	(table) => [
		uniqueIndex("abuse_targets_report_normalized_unique").on(table.reportId, table.normalizedTarget),
		index("abuse_targets_report_ordinal_idx").on(table.reportId, table.ordinal),
	],
);

export const abuseProviderRoutes = sqliteTable(
	"abuse_provider_routes",
	{
		id: d1SnowflakeId("id").primaryKey(),
		reportId: d1SnowflakeId("report_id")
			.notNull()
			.references(() => abuseReports.id, { onDelete: "cascade" }),
		targetId: d1SnowflakeId("target_id")
			.notNull()
			.references(() => abuseTargets.id, { onDelete: "cascade" }),
		routeKey: text("route_key").notNull(),
		providerRegistryKey: text("provider_registry_key").notNull(),
		providerDisplayName: text("provider_display_name").notNull(),
		routeType: text("route_type", { enum: abuseRouteTypes }).notNull(),
		verifiedEmail: text("verified_email"),
		providerDefinitionVersion: text("provider_definition_version"),
		providerDefinitionHash: text("provider_definition_hash"),
		resolverProvenance: text("resolver_provenance", { mode: "json" }).$type<Record<string, unknown>>().notNull(),
		resolutionSnapshot: text("resolution_snapshot", { mode: "json" }).$type<Record<string, unknown>>().notNull(),
		caseReference: text("case_reference"),
		status: text("status", { enum: abuseRouteStatuses }).notNull().default("resolving"),
		createdAt: d1Timestamp("created_at")
			.notNull()
			.default(sql`(unixepoch() * 1000)`),
		updatedAt: d1Timestamp("updated_at")
			.notNull()
			.default(sql`(unixepoch() * 1000)`),
	},
	(table) => [
		uniqueIndex("abuse_provider_routes_target_route_key_unique").on(table.targetId, table.routeKey),
		index("abuse_provider_routes_report_status_idx").on(table.reportId, table.status),
		index("abuse_provider_routes_target_idx").on(table.targetId),
		index("abuse_provider_routes_registry_key_idx").on(table.providerRegistryKey),
	],
);

export const abuseProviderRuns = sqliteTable(
	"abuse_provider_runs",
	{
		id: d1SnowflakeId("id").primaryKey(),
		reportId: d1SnowflakeId("report_id")
			.notNull()
			.references(() => abuseReports.id, { onDelete: "cascade" }),
		routeId: d1SnowflakeId("route_id")
			.notNull()
			.references(() => abuseProviderRoutes.id, { onDelete: "cascade" }),
		providerPayload: text("provider_payload", { mode: "json" }).$type<Record<string, unknown>>().notNull(),
		payloadHash: text("payload_hash").notNull(),
		correlationKey: text("correlation_key").notNull(),
		attemptCount: d1Integer("attempt_count").notNull().default(0),
		executionStatus: text("execution_status", { enum: abuseRunStatuses }).notNull().default("pending"),
		confirmationId: text("confirmation_id"),
		confirmationText: text("confirmation_text"),
		finalUrl: text("final_url"),
		submittedTargets: text("submitted_targets", { mode: "json" })
			.$type<string[]>()
			.notNull()
			.default(sql`'[]'`),
		failureReason: text("failure_reason"),
		createdAt: d1Timestamp("created_at")
			.notNull()
			.default(sql`(unixepoch() * 1000)`),
		updatedAt: d1Timestamp("updated_at")
			.notNull()
			.default(sql`(unixepoch() * 1000)`),
	},
	(table) => [
		uniqueIndex("abuse_provider_runs_correlation_key_unique").on(table.correlationKey),
		index("abuse_provider_runs_route_created_idx").on(table.routeId, table.createdAt),
		index("abuse_provider_runs_report_created_idx").on(table.reportId, table.createdAt),
		index("abuse_provider_runs_status_updated_idx").on(table.executionStatus, table.updatedAt),
	],
);

export const abuseArtifacts = sqliteTable(
	"abuse_artifacts",
	{
		id: d1SnowflakeId("id").primaryKey(),
		reportId: d1SnowflakeId("report_id")
			.notNull()
			.references(() => abuseReports.id, { onDelete: "cascade" }),
		targetId: d1SnowflakeId("target_id").references(() => abuseTargets.id, { onDelete: "set null" }),
		routeId: d1SnowflakeId("route_id").references(() => abuseProviderRoutes.id, { onDelete: "set null" }),
		runId: d1SnowflakeId("run_id").references(() => abuseProviderRuns.id, { onDelete: "set null" }),
		name: text("name").notNull(),
		kind: text("kind").notNull(),
		mimeType: text("mime_type").notNull(),
		sha256: text("sha256").notNull(),
		size: d1Integer("size").notNull(),
		metadata: text("metadata", { mode: "json" }).$type<Record<string, unknown>>(),
		createdAt: d1Timestamp("created_at")
			.notNull()
			.default(sql`(unixepoch() * 1000)`),
	},
	(table) => [
		index("abuse_artifacts_report_sha_size_idx").on(table.reportId, table.sha256, table.size),
		index("abuse_artifacts_report_kind_created_idx").on(table.reportId, table.kind, table.createdAt),
		index("abuse_artifacts_run_idx").on(table.runId),
	],
);

export const abuseMailMessages = sqliteTable(
	"abuse_mail_messages",
	{
		id: d1SnowflakeId("id").primaryKey(),
		reportId: d1SnowflakeId("report_id")
			.notNull()
			.references(() => abuseReports.id, { onDelete: "cascade" }),
		routeId: d1SnowflakeId("route_id")
			.notNull()
			.references(() => abuseProviderRoutes.id, { onDelete: "cascade" }),
		runId: d1SnowflakeId("run_id").references(() => abuseProviderRuns.id, { onDelete: "set null" }),
		direction: text("direction", { enum: abuseMailDirections }).notNull(),
		kind: text("kind").notNull(),
		status: text("status").notNull(),
		fromAddress: text("from_address"),
		toAddresses: text("to_addresses", { mode: "json" })
			.$type<string[]>()
			.notNull()
			.default(sql`'[]'`),
		subject: text("subject"),
		textBody: text("text_body"),
		messageId: text("message_id"),
		inReplyTo: text("in_reply_to"),
		references: text("references", { mode: "json" })
			.$type<string[]>()
			.notNull()
			.default(sql`'[]'`),
		replyAddress: text("reply_address"),
		correlationKey: text("correlation_key"),
		classification: text("classification", { enum: abuseMailClassifications }),
		rawArtifactId: d1SnowflakeId("raw_artifact_id").references(() => abuseArtifacts.id, { onDelete: "set null" }),
		attachmentArtifactIds: text("attachment_artifact_ids", { mode: "json" })
			.$type<string[]>()
			.notNull()
			.default(sql`'[]'`),
		imapMailbox: text("imap_mailbox"),
		imapUidValidity: d1Integer("imap_uidvalidity"),
		imapUid: d1Integer("imap_uid"),
		processingAttempts: d1Integer("processing_attempts").notNull().default(0),
		disposition: text("disposition"),
		error: text("error"),
		occurredAt: d1Timestamp("occurred_at").notNull(),
		createdAt: d1Timestamp("created_at")
			.notNull()
			.default(sql`(unixepoch() * 1000)`),
		updatedAt: d1Timestamp("updated_at")
			.notNull()
			.default(sql`(unixepoch() * 1000)`),
	},
	(table) => [
		uniqueIndex("abuse_mail_messages_imap_uid_unique").on(table.imapMailbox, table.imapUidValidity, table.imapUid),
		index("abuse_mail_messages_route_occurred_idx").on(table.routeId, table.occurredAt),
		index("abuse_mail_messages_report_occurred_idx").on(table.reportId, table.occurredAt),
		index("abuse_mail_messages_message_id_idx").on(table.messageId),
		index("abuse_mail_messages_reply_address_idx").on(table.replyAddress),
	],
);

export const jobs = sqliteTable(
	"jobs",
	{
		id: d1SnowflakeId("id").primaryKey(),
		jobType: text("job_type", { enum: jobTypes }).notNull(),
		reportId: d1SnowflakeId("report_id").references(() => abuseReports.id, { onDelete: "cascade" }),
		routeId: d1SnowflakeId("route_id").references(() => abuseProviderRoutes.id, { onDelete: "cascade" }),
		runId: d1SnowflakeId("run_id").references(() => abuseProviderRuns.id, { onDelete: "cascade" }),
		payload: text("payload", { mode: "json" }).$type<Record<string, unknown>>(),
		dedupeKey: text("dedupe_key"),
		fairKey: text("fair_key"),
		serialKey: text("serial_key"),
		status: text("status", { enum: jobStatuses }).notNull().default("queued"),
		leaseOwner: text("lease_owner"),
		leaseExpiresAt: d1Timestamp("lease_expires_at"),
		retryCount: d1Integer("retry_count").notNull().default(0),
		nextAttemptAt: d1Timestamp("next_attempt_at").notNull(),
		unknownExternalState: int("unknown_external_state", { mode: "boolean" }).notNull().default(false),
		lastError: text("last_error"),
		waitingSince: d1Timestamp("waiting_since"),
		createdAt: d1Timestamp("created_at")
			.notNull()
			.default(sql`(unixepoch() * 1000)`),
		updatedAt: d1Timestamp("updated_at")
			.notNull()
			.default(sql`(unixepoch() * 1000)`),
	},
	(table) => [
		index("jobs_claim_idx").on(table.status, table.nextAttemptAt, table.leaseExpiresAt),
		index("jobs_route_status_idx").on(table.routeId, table.status),
		index("jobs_report_status_idx").on(table.reportId, table.status, table.nextAttemptAt),
		index("jobs_dedupe_idx").on(table.dedupeKey, table.status),
		index("jobs_serial_status_idx").on(table.serialKey, table.status),
		index("jobs_type_fair_status_idx").on(table.jobType, table.fairKey, table.status),
	],
);

export const abuseEvents = sqliteTable(
	"abuse_events",
	{
		id: d1SnowflakeId("id").primaryKey(),
		reportId: d1SnowflakeId("report_id")
			.notNull()
			.references(() => abuseReports.id, { onDelete: "cascade" }),
		targetId: d1SnowflakeId("target_id").references(() => abuseTargets.id, { onDelete: "set null" }),
		routeId: d1SnowflakeId("route_id").references(() => abuseProviderRoutes.id, { onDelete: "set null" }),
		runId: d1SnowflakeId("run_id").references(() => abuseProviderRuns.id, { onDelete: "set null" }),
		jobId: d1SnowflakeId("job_id").references(() => jobs.id, { onDelete: "set null" }),
		eventType: text("event_type").notNull(),
		data: text("data", { mode: "json" })
			.$type<Record<string, unknown>>()
			.notNull()
			.default(sql`'{}'`),
		createdAt: d1Timestamp("created_at")
			.notNull()
			.default(sql`(unixepoch() * 1000)`),
	},
	(table) => [
		index("abuse_events_report_created_idx").on(table.reportId, table.createdAt),
		index("abuse_events_route_created_idx").on(table.routeId, table.createdAt),
		index("abuse_events_event_type_idx").on(table.eventType, table.createdAt),
		index("abuse_events_report_type_created_idx").on(table.reportId, table.eventType, table.createdAt),
	],
);

export const retractedSiteGroups = sqliteTable("retracted_site_groups", {
	siteGroup: text("site_group").primaryKey(),
	submissionId: d1SnowflakeId("submission_id")
		.notNull()
		.references(() => submissions.id, { onDelete: "cascade" }),
	reason: text("reason").notNull(),
	createdAt: d1Timestamp("created_at")
		.notNull()
		.default(sql`(unixepoch() * 1000)`),
});

export const abuseLocks = sqliteTable(
	"abuse_locks",
	{
		lockKey: text("lock_key").primaryKey(),
		owner: text("owner").notNull(),
		leaseExpiresAt: d1Timestamp("lease_expires_at").notNull(),
		updatedAt: d1Timestamp("updated_at")
			.notNull()
			.default(sql`(unixepoch() * 1000)`),
	},
	(table) => [index("abuse_locks_lease_idx").on(table.leaseExpiresAt)],
);

export const providerLoginSessions = sqliteTable("provider_login_sessions", {
	sessionKey: text("session_key").primaryKey(),
	session: text("session", { mode: "json" }).$type<Record<string, unknown>>(),
	expiresAt: d1Integer("expires_at"),
	failureMessage: text("failure_message"),
	failureUntil: d1Integer("failure_until"),
	updatedAt: d1Integer("updated_at").notNull(),
});

export type AbuseReport = InferSelectModel<typeof abuseReports>;
export type AbuseReportCase = InferSelectModel<typeof abuseReportCases>;
export type AbuseTarget = InferSelectModel<typeof abuseTargets>;
export type AbuseProviderRoute = InferSelectModel<typeof abuseProviderRoutes>;
export type AbuseProviderRun = InferSelectModel<typeof abuseProviderRuns>;
export type AbuseArtifactRecord = InferSelectModel<typeof abuseArtifacts>;
export type AbuseMailMessage = InferSelectModel<typeof abuseMailMessages>;
export type Job = InferSelectModel<typeof jobs>;
export type AbuseEvent = InferSelectModel<typeof abuseEvents>;
export type RetractedSiteGroup = InferSelectModel<typeof retractedSiteGroups>;
export type AbuseLock = InferSelectModel<typeof abuseLocks>;
export type ProviderLoginSession = InferSelectModel<typeof providerLoginSessions>;
