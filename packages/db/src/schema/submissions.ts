import { type InferSelectModel, sql } from "drizzle-orm";
import { index, int, sqliteTable, text, uniqueIndex } from "drizzle-orm/sqlite-core";
import { d1Integer, d1SnowflakeId, d1Timestamp } from "../types";

export const submissionKind = ["email", "website"] as const;
export type SubmissionKind = (typeof submissionKind)[number];

export const submissionStatus = [
	"queued",
	"running",
	"failed",
	"reported",
	"invalid",
	"collected",
	"retracted",
] as const;
export type SubmissionStatus = (typeof submissionStatus)[number];

export type SubmissionVerdictOverride = {
	verdict: "benign";
	reason: string;
	at: string;
};

export const analysisRunStatus = ["running", "completed", "failed"] as const;
export type AnalysisRunStatus = (typeof analysisRunStatus)[number];

export const analysisRunKind = ["analysis", "classification"] as const;
export type AnalysisRunKind = (typeof analysisRunKind)[number];

export type ReportedAs = "phishing" | "malware" | "phishing_and_malware" | "deceptive_funnel";

export type WebsiteSiteFinding = "phishing" | "malware" | "benign" | "inconclusive" | string;

export type EmailSubmissionData = Record<string, unknown> & {
	subject?: string;
	linkedWebsites?: Array<{ url: string; submissionId: string }>;
};

export type WebsiteSubmissionData = Record<string, unknown> & {
	url: string;
	archiveUrl?: string;
};

export type SubmissionData =
	| { kind: "email"; email?: EmailSubmissionData }
	| { kind: "website"; website: WebsiteSubmissionData };

export const submissions = sqliteTable(
	"submissions",
	{
		id: d1SnowflakeId("id").primaryKey(),
		kind: text("kind", { enum: submissionKind }).notNull(),
		source: text("source"),
		data: text("data", { mode: "json" }).$type<SubmissionData>().notNull(),
		dedupeKey: text("dedupe_key").notNull(),
		status: text("status", { enum: submissionStatus }).notNull().default("running"),
		info: text("info"),
		reporterIp: text("reporter_ip"),
		reporterCountry: text("reporter_country"),
		reporterHeaders: text("reporter_headers", { mode: "json" }).$type<Record<string, string>>(),
		siteGroup: text("site_group"),
		title: text("title"),
		reportedAs: text("reported_as").$type<ReportedAs>(),
		verdictOverride: text("verdict_override", { mode: "json" }).$type<SubmissionVerdictOverride>(),
		createdAt: d1Timestamp("created_at")
			.notNull()
			.default(sql`(unixepoch() * 1000)`),
		updatedAt: d1Timestamp("updated_at")
			.notNull()
			.default(sql`(unixepoch() * 1000)`),
	},
	(table) => [
		uniqueIndex("submissions_dedupe_key_unique").on(table.dedupeKey),
		index("submissions_kind_received_at_idx").on(table.kind),
		index("submissions_status_received_at_idx").on(table.status),
		index("submissions_source_idx").on(table.source),
		index("submissions_site_group_status_idx").on(table.siteGroup, table.status),
		index("submissions_list_covering_idx").on(
			table.createdAt,
			table.id,
			table.status,
			table.kind,
			table.siteGroup,
			table.title,
			table.reportedAs,
		),
		index("submissions_status_created_id_idx").on(table.status, table.createdAt, table.id),
		index("submissions_id_site_group_idx").on(table.id, table.siteGroup),
		index("submissions_created_id_desc_idx").on(sql`${table.createdAt} DESC`, sql`${table.id} DESC`),
	],
);

export type Submission = InferSelectModel<typeof submissions>;

export const submissionRetryTrigger = ["manual", "automatic"] as const;
export type SubmissionRetryTrigger = (typeof submissionRetryTrigger)[number];

export const submissionRetries = sqliteTable(
	"submission_retries",
	{
		id: d1SnowflakeId("id").primaryKey(),
		submissionId: d1SnowflakeId("submission_id")
			.notNull()
			.references(() => submissions.id, { onDelete: "cascade" }),
		fromStatus: text("from_status", { enum: submissionStatus }).notNull(),
		previousInfo: text("previous_info"),
		previousFinding: text("previous_finding").$type<WebsiteSiteFinding>(),
		trigger: text("trigger", { enum: submissionRetryTrigger }).notNull(),
		createdAt: d1Timestamp("created_at")
			.notNull()
			.default(sql`(unixepoch() * 1000)`),
	},
	(table) => [
		index("submission_retries_submission_created_idx").on(table.submissionId, table.createdAt),
		index("submission_retries_created_idx").on(table.createdAt),
	],
);

export type SubmissionRetry = InferSelectModel<typeof submissionRetries>;

export const analysisRuns = sqliteTable(
	"analysis_runs",
	{
		id: d1SnowflakeId("id").primaryKey(),
		submissionId: d1SnowflakeId("submission_id")
			.notNull()
			.references(() => submissions.id, { onDelete: "cascade" }),
		status: text("status", { enum: analysisRunStatus }).notNull().default("running"),
		analysisKind: text("analysis_kind", { enum: analysisRunKind }).notNull(),
		input: text("input", { mode: "json" }).$type<Array<Record<string, unknown>>>(),
		output: text("output", { mode: "json" }).$type<Array<Record<string, unknown>>>(),
		tokensUsed: d1Integer("tokens_used"),
		data: text("data", { mode: "json" }).$type<Record<string, unknown>>(),
		createdAt: d1Timestamp("created_at")
			.notNull()
			.default(sql`(unixepoch() * 1000)`),
	},
	(table) => [index("analysis_runs_submission_created_idx").on(table.submissionId, table.createdAt)],
);

export type AnalysisRun = InferSelectModel<typeof analysisRuns>;

export const artifacts = sqliteTable(
	"artifacts",
	{
		id: d1SnowflakeId("id").primaryKey(),
		submissionId: d1SnowflakeId("submission_id").references(() => submissions.id, {
			onDelete: "cascade",
		}),
		name: text("name"),
		kind: text("kind").notNull(),
		createdAt: d1Timestamp("created_at")
			.notNull()
			.default(sql`(unixepoch() * 1000)`),
		archivedAt: d1Timestamp("archived_at"),
		mimeType: text("mime_type"),
		sha256: text("sha256").notNull(),
		size: d1Integer("size").notNull(),
	},
	(table) => [index("artifacts_submission_kind_created_idx").on(table.submissionId, table.kind, table.createdAt)],
);

export type ArtifactRecord = InferSelectModel<typeof artifacts>;

export const mailIngestRoute = ["reply", "intake", "ignored", "failed"] as const;
export type MailIngestRoute = (typeof mailIngestRoute)[number];

/**
 * Idempotency and disposition ledger for inbound email.
 * - Legacy IMAP rows populate `(mailbox, uid_validity, uid)`.
 * - Cloudflare Email Routing rows populate unique `ingest_key` (e.g. SHA-256 of raw RFC 5322 bytes or Message-ID).
 */
export const mailIngest = sqliteTable(
	"mail_ingest",
	{
		id: d1SnowflakeId("id").primaryKey(),
		mailbox: text("mailbox").notNull(),
		uidValidity: d1Integer("uid_validity"),
		uid: d1Integer("uid"),
		ingestKey: text("ingest_key"),
		messageId: text("message_id"),
		route: text("route", { enum: mailIngestRoute }).notNull(),
		reason: text("reason"),
		attempts: d1Integer("attempts").notNull().default(1),
		terminal: int("terminal", { mode: "boolean" }).notNull().default(true),
		processedAt: d1Timestamp("processed_at").notNull(),
		createdAt: d1Timestamp("created_at")
			.notNull()
			.default(sql`(unixepoch() * 1000)`),
		updatedAt: d1Timestamp("updated_at")
			.notNull()
			.default(sql`(unixepoch() * 1000)`),
	},
	(table) => [
		uniqueIndex("mail_ingest_mailbox_uid_unique").on(table.mailbox, table.uidValidity, table.uid),
		uniqueIndex("mail_ingest_ingest_key_unique").on(table.ingestKey),
		index("mail_ingest_message_id_idx").on(table.messageId),
		index("mail_ingest_route_processed_idx").on(table.route, table.processedAt),
	],
);

export type MailIngest = InferSelectModel<typeof mailIngest>;
