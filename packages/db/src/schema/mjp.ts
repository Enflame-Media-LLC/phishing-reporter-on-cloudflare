import { type InferSelectModel, sql } from "drizzle-orm";
import { index, sqliteTable, text } from "drizzle-orm/sqlite-core";
import { d1Integer, d1SnowflakeId, d1Timestamp } from "../types";
import { campaigns } from "./campaign";

export const mjpSessionStatus = ["active", "expired", "disconnected"] as const;
export type MjpSessionStatus = (typeof mjpSessionStatus)[number];

export const mjpSessions = sqliteTable("mjp_sessions", {
	id: d1Integer("id").primaryKey(),
	jsessionId: text("jsession_id").notNull().default(""),
	xsrfToken: text("xsrf_token").notNull().default(""),
	userDisplayName: text("user_display_name"),
	userSafeId: text("user_safe_id"),
	inactivityTimeout: d1Integer("inactivity_timeout"),
	absoluteTimeout: d1Integer("absolute_timeout"),
	lastKeepAliveAt: d1Timestamp("last_keep_alive_at"),
	status: text("status", { enum: mjpSessionStatus }).notNull().default("disconnected"),
	lastError: text("last_error"),
	incomingCount: d1Integer("incoming_count").notNull().default(0),
	incomingUnreadCount: d1Integer("incoming_unread_count").notNull().default(0),
	latestIncomingAt: d1Timestamp("latest_incoming_at"),
	lastIncomingSyncAt: d1Timestamp("last_incoming_sync_at"),
	updatedAt: d1Timestamp("updated_at")
		.notNull()
		.default(sql`(unixepoch() * 1000)`),
});

export type MjpSession = InferSelectModel<typeof mjpSessions>;

export const mjpSubmissionKind = ["complaint", "supplement"] as const;
export type MjpSubmissionKind = (typeof mjpSubmissionKind)[number];

export const mjpSubmissionStatus = ["queued", "sending", "sent", "failed"] as const;
export type MjpSubmissionStatus = (typeof mjpSubmissionStatus)[number];

export const mjpSubmissions = sqliteTable(
	"mjp_submissions",
	{
		id: d1SnowflakeId("id").primaryKey(),
		campaignId: d1SnowflakeId("campaign_id")
			.notNull()
			.references(() => campaigns.id, { onDelete: "cascade" }),
		authorityId: text("authority_id").notNull(),
		authorityName: text("authority_name").notNull(),
		readerSafeId: text("reader_safe_id"),
		kind: text("kind", { enum: mjpSubmissionKind }).notNull(),
		subject: text("subject").notNull(),
		messageUuid: text("message_uuid"),
		status: text("status", { enum: mjpSubmissionStatus }).notNull().default("queued"),
		remoteStatus: text("remote_status"),
		caseReference: text("case_reference"),
		attachmentNames: text("attachment_names", { mode: "json" })
			.$type<string[]>()
			.notNull()
			.default(sql`'[]'`),
		memberKeys: text("member_keys", { mode: "json" })
			.$type<string[]>()
			.notNull()
			.default(sql`'[]'`),
		siteCount: d1Integer("site_count").notNull().default(0),
		receiptMeta: text("receipt_meta", { mode: "json" }).$type<Record<string, unknown>>(),
		sentAt: d1Timestamp("sent_at"),
		lastSyncedAt: d1Timestamp("last_synced_at"),
		lastError: text("last_error"),
		createdAt: d1Timestamp("created_at")
			.notNull()
			.default(sql`(unixepoch() * 1000)`),
		updatedAt: d1Timestamp("updated_at")
			.notNull()
			.default(sql`(unixepoch() * 1000)`),
	},
	(table) => [
		index("mjp_submissions_campaign_created_idx").on(table.campaignId, table.createdAt),
		index("mjp_submissions_status_idx").on(table.status),
		index("mjp_submissions_message_uuid_idx").on(table.messageUuid),
	],
);

export type MjpSubmission = InferSelectModel<typeof mjpSubmissions>;
