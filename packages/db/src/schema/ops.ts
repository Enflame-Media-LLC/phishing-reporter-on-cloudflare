import { type InferSelectModel, sql } from "drizzle-orm";
import { index, sqliteTable, text } from "drizzle-orm/sqlite-core";
import { d1Integer, d1Timestamp } from "../types";

/**
 * Strongly consistent Certificate Transparency log tailer cursors.
 * Stored in D1 instead of KV to avoid eventual-consistency stale reads and ~345k KV writes/month.
 */
export const ctLogCursors = sqliteTable("ct_log_cursors", {
	logUrl: text("log_url").primaryKey(),
	treeSize: d1Integer("tree_size").notNull().default(0),
	lastEntryIndex: d1Integer("last_entry_index").notNull().default(0),
	sthTimestamp: d1Timestamp("sth_timestamp"),
	updatedAt: d1Timestamp("updated_at")
		.notNull()
		.default(sql`(unixepoch() * 1000)`),
});

export type CtLogCursor = InferSelectModel<typeof ctLogCursors>;

/**
 * Cooldown deduplication table for exception-only GitHub issue error reporting.
 * Prevents duplicate issue storms across distributed Worker isolates without an always-on Tail Worker.
 */
export const errorReportDedupe = sqliteTable(
	"error_report_dedupe",
	{
		fingerprint: text("fingerprint").primaryKey(),
		issueNumber: d1Integer("issue_number"),
		lastReportedAt: d1Timestamp("last_reported_at").notNull(),
		occurrenceCount: d1Integer("occurrence_count").notNull().default(1),
		lastMessage: text("last_message"),
		updatedAt: d1Timestamp("updated_at")
			.notNull()
			.default(sql`(unixepoch() * 1000)`),
	},
	(table) => [index("error_report_dedupe_reported_idx").on(table.lastReportedAt)],
);

export type ErrorReportDedupe = InferSelectModel<typeof errorReportDedupe>;
