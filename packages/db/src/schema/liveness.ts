import { type InferSelectModel, sql } from "drizzle-orm";
import { index, sqliteTable, text } from "drizzle-orm/sqlite-core";
import { d1Integer, d1SnowflakeId, d1Timestamp } from "../types";
import { abuseReports, abuseTargets } from "./abuse";

export const siteCheckStates = [
	"online",
	"redirected",
	"unreachable",
	"persistently_unreachable",
	"removed",
	"host_suspended",
	"cdn_blocked",
	"parked",
	"domain_suspended",
	"domain_gone",
	"backend_down",
] as const;
export type SiteCheckState = (typeof siteCheckStates)[number];

export const TAKEN_DOWN_STATES: readonly SiteCheckState[] = [
	"domain_suspended",
	"domain_gone",
	"host_suspended",
	"cdn_blocked",
	"backend_down",
	"persistently_unreachable",
];

export type SiteHosting = Record<string, unknown>;
export type PageFingerprints = Record<string, unknown>;

export const siteChecks = sqliteTable(
	"site_checks",
	{
		id: d1SnowflakeId("id").primaryKey(),
		reportId: d1SnowflakeId("report_id")
			.notNull()
			.references(() => abuseReports.id, { onDelete: "cascade" }),
		targetId: d1SnowflakeId("target_id")
			.notNull()
			.references(() => abuseTargets.id, { onDelete: "cascade" }),
		url: text("url").notNull(),
		state: text("state", { enum: siteCheckStates }).notNull(),
		httpStatus: d1Integer("http_status"),
		finalUrl: text("final_url"),
		resolvedAddresses: text("resolved_addresses", { mode: "json" })
			.$type<string[]>()
			.notNull()
			.default(sql`'[]'`),
		hosting: text("hosting", { mode: "json" }).$type<SiteHosting>(),
		domainStatuses: text("domain_statuses", { mode: "json" })
			.$type<string[]>()
			.notNull()
			.default(sql`'[]'`),
		pageFingerprints: text("page_fingerprints", { mode: "json" }).$type<PageFingerprints>(),
		detail: text("detail"),
		checkedAt: d1Timestamp("checked_at").notNull(),
	},
	(table) => [
		index("site_checks_target_checked_idx").on(table.targetId, table.checkedAt),
		index("site_checks_report_checked_idx").on(table.reportId, table.checkedAt),
	],
);

export type SiteCheck = InferSelectModel<typeof siteChecks>;
