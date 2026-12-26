import { type InferSelectModel, sql } from "drizzle-orm";
import { index, int, sqliteTable, text } from "drizzle-orm/sqlite-core";
import { d1SnowflakeId, d1Timestamp } from "../types";

export type BrandChannel =
	| { kind: "email"; address: string }
	| { kind: "form"; url: string; maxUrls?: number }
	| { kind: "none"; advice: string };

export const brandConfidences = ["verified", "reported"] as const;
export type BrandConfidence = (typeof brandConfidences)[number];

export const brandActors = ["migration", "operator", "discovery"] as const;
export type BrandActor = (typeof brandActors)[number];

export const transferBases = ["eu", "adequacy", "dpf", "49_1_d"] as const;
export type TransferBasis = (typeof transferBases)[number];

export const brandOwners = sqliteTable("brand_owners", {
	id: text("id").primaryKey(),
	name: text("name").notNull(),
	domainPattern: text("domain_pattern"),
	channel: text("channel", { mode: "json" }).$type<BrandChannel>().notNull(),
	confidence: text("confidence", { enum: brandConfidences }).notNull(),
	source: text("source").notNull(),
	quote: text("quote").notNull(),
	checkedAt: d1Timestamp("checked_at").notNull(),
	addedBy: text("added_by", { enum: brandActors }).notNull(),
	transferBasis: text("transfer_basis", { enum: transferBases }),
	enabled: int("enabled", { mode: "boolean" }).notNull().default(true),
	createdAt: d1Timestamp("created_at")
		.notNull()
		.default(sql`(unixepoch() * 1000)`),
	updatedAt: d1Timestamp("updated_at")
		.notNull()
		.default(sql`(unixepoch() * 1000)`),
});

export const brandOwnerDomains = sqliteTable(
	"brand_owner_domains",
	{
		domain: text("domain").primaryKey(),
		ownerId: text("owner_id")
			.notNull()
			.references(() => brandOwners.id, { onDelete: "cascade" }),
	},
	(table) => [index("brand_owner_domains_owner_idx").on(table.ownerId)],
);

export const brandOwnerChanges = sqliteTable(
	"brand_owner_changes",
	{
		id: d1SnowflakeId("id").primaryKey(),
		ownerId: text("owner_id")
			.notNull()
			.references(() => brandOwners.id, { onDelete: "cascade" }),
		actor: text("actor", { enum: brandActors }).notNull(),
		reason: text("reason").notNull(),
		before: text("before", { mode: "json" }).$type<Record<string, unknown>>(),
		after: text("after", { mode: "json" }).$type<Record<string, unknown>>().notNull(),
		createdAt: d1Timestamp("created_at")
			.notNull()
			.default(sql`(unixepoch() * 1000)`),
	},
	(table) => [index("brand_owner_changes_owner_idx").on(table.ownerId, table.createdAt)],
);

export const discoveryStatuses = ["found", "none", "rejected", "failed"] as const;
export type DiscoveryStatus = (typeof discoveryStatuses)[number];

export const brandChannelDiscoveries = sqliteTable("brand_channel_discoveries", {
	domain: text("domain").primaryKey(),
	brandName: text("brand_name").notNull(),
	officialUrl: text("official_url").notNull().default(""),
	status: text("status", { enum: discoveryStatuses }).notNull(),
	ownerId: text("owner_id").references(() => brandOwners.id, { onDelete: "set null" }),
	candidate: text("candidate", { mode: "json" }).$type<Record<string, unknown>>(),
	rejection: text("rejection"),
	checkedAt: d1Timestamp("checked_at").notNull(),
	nextAttemptAt: d1Timestamp("next_attempt_at"),
});

export type BrandOwnerRow = InferSelectModel<typeof brandOwners>;
export type BrandOwnerDomain = InferSelectModel<typeof brandOwnerDomains>;
export type BrandOwnerChange = InferSelectModel<typeof brandOwnerChanges>;
export type BrandChannelDiscovery = InferSelectModel<typeof brandChannelDiscoveries>;
