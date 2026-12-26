import { type InferSelectModel, sql } from "drizzle-orm";
import { index, int, primaryKey, sqliteTable, text, uniqueIndex } from "drizzle-orm/sqlite-core";
import { d1Integer, d1SnowflakeId, d1Timestamp } from "../types";
import { abuseReports } from "./abuse";
import { submissions } from "./submissions";

export const campaignIndicatorKinds = [
	"operator_server",
	"payment_receiver",
	"delivery_command",
	"kit_fingerprint",
	"ad_pixel",
	"ad_account",
	"origin_ip",
	"registered_domain",
] as const;
export type CampaignIndicatorKind = (typeof campaignIndicatorKinds)[number];

export type OperatorServerRole = "receives_data" | "delivers_malware";

export function operatorServerRoles(evidence: Record<string, unknown>): OperatorServerRole[] {
	return Array.isArray(evidence.roles)
		? evidence.roles.filter(
				(role): role is OperatorServerRole => role === "receives_data" || role === "delivers_malware",
			)
		: [];
}

export type VisitorGuidance = Record<string, unknown>;

export const campaigns = sqliteTable(
	"campaigns",
	{
		id: d1SnowflakeId("id").primaryKey(),
		mergedInto: d1SnowflakeId("merged_into"),
		title: text("title"),
		summary: text("summary"),
		summarySiteCount: d1Integer("summary_site_count"),
		visitorGuidance: text("visitor_guidance", { mode: "json" }).$type<VisitorGuidance>(),
		createdAt: d1Timestamp("created_at")
			.notNull()
			.default(sql`(unixepoch() * 1000)`),
		updatedAt: d1Timestamp("updated_at")
			.notNull()
			.default(sql`(unixepoch() * 1000)`),
	},
	(table) => [
		index("campaigns_merged_into_idx").on(table.mergedInto),
		index("campaigns_created_id_desc_idx").on(sql`${table.createdAt} DESC`, sql`${table.id} DESC`),
	],
);

const memberColumns = {
	submissionId: d1SnowflakeId("submission_id")
		.notNull()
		.references(() => submissions.id, { onDelete: "cascade" }),
	reportId: d1SnowflakeId("report_id")
		.notNull()
		.references(() => abuseReports.id, { onDelete: "cascade" }),
};

export const campaignMembers = sqliteTable(
	"campaign_members",
	{
		...memberColumns,
		campaignId: d1SnowflakeId("campaign_id")
			.notNull()
			.references(() => campaigns.id, { onDelete: "cascade" }),
		joinedAt: d1Timestamp("joined_at")
			.notNull()
			.default(sql`(unixepoch() * 1000)`),
	},
	(table) => [
		primaryKey({ columns: [table.submissionId, table.reportId] }),
		index("campaign_members_campaign_idx").on(table.campaignId, table.joinedAt),
	],
);

export const campaignSiteFacts = sqliteTable(
	"campaign_site_facts",
	{
		...memberColumns,
		language: text("language"),
		thumbnailArtifactId: d1SnowflakeId("thumbnail_artifact_id"),
		blankCapture: int("blank_capture", { mode: "boolean" }).notNull().default(false),
		updatedAt: d1Timestamp("updated_at")
			.notNull()
			.default(sql`(unixepoch() * 1000)`),
	},
	(table) => [primaryKey({ columns: [table.submissionId, table.reportId] })],
);

export type CampaignIndicatorEvidence = Record<string, unknown>;

export const campaignIndicators = sqliteTable(
	"campaign_indicators",
	{
		id: d1SnowflakeId("id").primaryKey(),
		...memberColumns,
		kind: text("kind", { enum: campaignIndicatorKinds }).notNull(),
		value: text("value").notNull(),
		links: int("links", { mode: "boolean" }).notNull(),
		evidence: text("evidence", { mode: "json" }).$type<CampaignIndicatorEvidence>().notNull(),
		createdAt: d1Timestamp("created_at")
			.notNull()
			.default(sql`(unixepoch() * 1000)`),
	},
	(table) => [
		uniqueIndex("campaign_indicators_member_kind_value_unique").on(
			table.submissionId,
			table.reportId,
			table.kind,
			table.value,
		),
		index("campaign_indicators_kind_value_idx").on(table.kind, table.value),
	],
);

export const kitHashChecks = sqliteTable("kit_hash_checks", {
	sha256: text("sha256").primaryKey(),
	library: text("library"),
	checkedAt: d1Timestamp("checked_at").notNull(),
});

export const kitSiblingFinds = sqliteTable(
	"kit_sibling_finds",
	{
		sha256: text("sha256").notNull(),
		site: text("site").notNull(),
		reportId: d1SnowflakeId("report_id")
			.notNull()
			.references(() => abuseReports.id, { onDelete: "cascade" }),
		foundAt: d1Timestamp("found_at")
			.notNull()
			.default(sql`(unixepoch() * 1000)`),
	},
	(table) => [primaryKey({ columns: [table.sha256, table.site, table.reportId] })],
);

export const kitHostChecks = sqliteTable("kit_host_checks", {
	host: text("host").primaryKey(),
	platform: int("platform", { mode: "boolean" }).notNull(),
	checkedAt: d1Timestamp("checked_at").notNull(),
});

export type Campaign = InferSelectModel<typeof campaigns>;
export type CampaignMember = InferSelectModel<typeof campaignMembers>;
export type CampaignSiteFact = InferSelectModel<typeof campaignSiteFacts>;
export type CampaignIndicator = InferSelectModel<typeof campaignIndicators>;
export type KitHashCheck = InferSelectModel<typeof kitHashChecks>;
export type KitSiblingFind = InferSelectModel<typeof kitSiblingFinds>;
export type KitHostCheck = InferSelectModel<typeof kitHostChecks>;
