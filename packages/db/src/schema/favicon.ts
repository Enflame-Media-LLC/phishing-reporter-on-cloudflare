import { type InferSelectModel, sql } from "drizzle-orm";
import { blob, index, sqliteTable, text } from "drizzle-orm/sqlite-core";
import { d1Timestamp } from "../types";

export const faviconStatuses = ["pending", "found", "missing"] as const;
export type FaviconStatus = (typeof faviconStatuses)[number];

export type FaviconSource = Record<string, unknown>;
export type FaviconFetchFailure = string;

export const favicons = sqliteTable(
	"favicons",
	{
		domain: text("domain").primaryKey(),
		status: text("status", { enum: faviconStatuses }).notNull(),
		png: blob("png").$type<Uint8Array>(),
		version: text("version"),
		source: text("source", { mode: "json" }).$type<FaviconSource>(),
		failure: text("failure").$type<FaviconFetchFailure>(),
		reason: text("reason"),
		fetchedAt: d1Timestamp("fetched_at"),
		checkAt: d1Timestamp("check_at").notNull(),
		claimedUntil: d1Timestamp("claimed_until"),
		createdAt: d1Timestamp("created_at")
			.notNull()
			.default(sql`(unixepoch() * 1000)`),
	},
	(table) => [index("favicons_check_at_idx").on(table.checkAt)],
);

export type Favicon = InferSelectModel<typeof favicons>;
