import { env } from "cloudflare:test";
import { eq } from "drizzle-orm";
import { beforeAll, describe, expect, test } from "vitest";
import { createD1Db } from "./client";
import {
	abuseReports,
	abuseTargets,
	artifacts,
	ctLogCursors,
	errorReportDedupe,
	mailIngest,
	submissions,
} from "./schema";
import { applyD1Migrations } from "./test_helpers";

describe("packages/db D1 schema and migrations (workerd Miniflare D1)", () => {
	beforeAll(async () => {
		await applyD1Migrations(env.DB);
	});

	test("round-trips 64-bit Snowflake ID above Number.MAX_SAFE_INTEGER bit-exact", async () => {
		const db = createD1Db(env.DB);
		const largeSnowflakeId = 720575940379279361n;
		const now = new Date("2026-12-25T20:00:00.000Z");

		await db.insert(submissions).values({
			id: largeSnowflakeId,
			kind: "website",
			data: { kind: "website", website: { url: "https://evil.example/login" } },
			dedupeKey: "website:evil.example/login",
			status: "queued",
			siteGroup: "evil.example",
			title: "https://evil.example/login",
			createdAt: now,
			updatedAt: now,
		});

		const [row] = await db.select().from(submissions).where(eq(submissions.id, largeSnowflakeId));
		expect(row).toBeDefined();
		expect(row!.id).toBe(720575940379279361n);
		expect(typeof row!.id).toBe("bigint");
		expect(row!.createdAt.getTime()).toBe(now.getTime());
		expect(row!.title).toBe("https://evil.example/login");
	});

	test("enforces foreign keys (rejects orphan child and cascades delete)", async () => {
		const db = createD1Db(env.DB);
		const missingSubId = 720575940379279999n;
		const now = new Date();

		await expect(
			db.insert(artifacts).values({
				id: 720575940379279998n,
				submissionId: missingSubId,
				kind: "screenshot",
				sha256: "a".repeat(64),
				size: 123,
				createdAt: now,
			}),
		).rejects.toThrow();

		const subId = 720575940379279500n;
		const reportId = 720575940379279501n;
		const targetId = 720575940379279502n;

		await db.insert(submissions).values({
			id: subId,
			kind: "website",
			data: { kind: "website", website: { url: "https://cascade.example" } },
			dedupeKey: "website:cascade.example",
			status: "running",
			createdAt: now,
			updatedAt: now,
		});
		await db.insert(abuseReports).values({
			id: reportId,
			submissionId: subId,
			trackingTokenHash: "track_hash_cascade_1",
			requestPayloadHash: "req_hash_cascade_1",
			allegationCategory: "phishing",
			description: "Cascade test report",
			createdAt: now,
			updatedAt: now,
		});
		await db.insert(abuseTargets).values({
			id: targetId,
			reportId,
			ordinal: 0,
			originalInput: "https://cascade.example",
			originalInputs: ["https://cascade.example"],
			normalizedTarget: "cascade.example",
			targetType: "domain",
			createdAt: now,
			updatedAt: now,
		});

		await db.delete(submissions).where(eq(submissions.id, subId));

		const remainingReports = await db.select().from(abuseReports).where(eq(abuseReports.id, reportId));
		const remainingTargets = await db.select().from(abuseTargets).where(eq(abuseTargets.id, targetId));
		expect(remainingReports).toHaveLength(0);
		expect(remainingTargets).toHaveLength(0);
	});

	test("supports mail_ingest.ingest_key uniqueness, ct_log_cursors, and error_report_dedupe", async () => {
		const db = createD1Db(env.DB);
		const now = new Date("2026-12-25T20:10:00.000Z");

		await db.insert(mailIngest).values({
			id: 720575940379279601n,
			mailbox: "cf-email-routing",
			ingestKey: "cf-msg-sha256-abc123",
			messageId: "<abc@spamreport.enflamemedia.com>",
			route: "intake",
			processedAt: now,
			createdAt: now,
			updatedAt: now,
		});

		await expect(
			db.insert(mailIngest).values({
				id: 720575940379279602n,
				mailbox: "cf-email-routing",
				ingestKey: "cf-msg-sha256-abc123",
				route: "intake",
				processedAt: now,
				createdAt: now,
				updatedAt: now,
			}),
		).rejects.toThrow();

		await db.insert(ctLogCursors).values({
			logUrl: "https://ct.cloudflare.com/logs/nimbus2026/",
			treeSize: 1000000,
			lastEntryIndex: 999500,
			sthTimestamp: now,
			updatedAt: now,
		});
		const [cursor] = await db
			.select()
			.from(ctLogCursors)
			.where(eq(ctLogCursors.logUrl, "https://ct.cloudflare.com/logs/nimbus2026/"));
		expect(cursor?.lastEntryIndex).toBe(999500);

		await db.insert(errorReportDedupe).values({
			fingerprint: "sha256:err_fp_1",
			issueNumber: 42,
			lastReportedAt: now,
			occurrenceCount: 3,
			lastMessage: "Unexpected 502 from provider",
			updatedAt: now,
		});
		const [dedupe] = await db
			.select()
			.from(errorReportDedupe)
			.where(eq(errorReportDedupe.fingerprint, "sha256:err_fp_1"));
		expect(dedupe?.issueNumber).toBe(42);
		expect(dedupe?.occurrenceCount).toBe(3);
	});
});
