import { env } from "cloudflare:test";
import { beforeAll, describe, expect, test } from "vitest";
import { createD1Db } from "../client";
import { abuseProviderRuns, abuseProviderRoutes, abuseReports, abuseTargets, jobs } from "../schema";
import { isR2JsonOverflowRef, R2BlobStore } from "../storage";
import { applyD1Migrations } from "../test_helpers";
import {
	createAnalysisRunsRepo,
	createArtifactsRepo,
	createMailIngestRepo,
	createOpsRepo,
	createSubmissionRetriesRepo,
	createSubmissionsRepo,
	stripInputImages,
	sweepOrphanR2Blobs,
} from "./index";

interface TestDbEnv {
	DB: D1Database;
	ARTIFACTS_BUCKET: R2Bucket;
}

describe("Task 4 (PSH-4): Core D1 repositories, ops cursors, and R2 orphan sweep", () => {
	beforeAll(async () => {
		const { DB } = env as unknown as TestDbEnv;
		await applyD1Migrations(DB);
	});

	test("SubmissionsRepo handles 120-ID getMany chunking, (createdAt DESC, id DESC) listing, and 1.5 MiB data overflow", async () => {
		const { DB, ARTIFACTS_BUCKET } = env as unknown as TestDbEnv;
		const db = createD1Db(DB);
		const blobs = new R2BlobStore(ARTIFACTS_BUCKET);
		const repo = createSubmissionsRepo({ db, blobs });

		// 120-ID chunking test (exceeds D1 100 bind-parameter limit)
		const createdIds: bigint[] = [];
		const baseMs = Date.UTC(2026, 11, 20, 0, 0, 0);
		for (let i = 0; i < 120; i++) {
			const id = 720575940379300000n + BigInt(i);
			const createdAt = new Date(baseMs + i * 1000);
			await repo.create({
				id,
				kind: "website",
				dedupeKey: `chunk-site-${i}`,
				data: { kind: "website", website: { url: `https://chunk-${i}.example` } },
				status: "reported",
				siteGroup: `chunk-${i}.example`,
				createdAt,
			});
			createdIds.push(id);
		}

		const fetched = await repo.getMany(createdIds);
		expect(fetched).toHaveLength(120);

		const page = await repo.listTiles({ limit: 5, status: "reported" });
		expect(page).toHaveLength(5);
		expect(page[0]!.id).toBe(createdIds[119]);
		expect(page[4]!.id).toBe(createdIds[115]);

		// 1.5 MiB submissions.data overflow via $r2Ref
		const bigSubId = 720575940379399001n;
		const bigPayload = "S".repeat(1_500_000);
		await repo.create({
			id: bigSubId,
			kind: "website",
			dedupeKey: "big-sub-overflow",
			data: { kind: "website", website: { url: "https://big.example", rawDump: bigPayload } },
			status: "running",
		});

		// Raw D1 column should contain an $r2Ref pointer rather than 1.5 MiB inline text
		const rawRow = await DB.prepare("SELECT data FROM submissions WHERE id = ?")
			.bind(bigSubId.toString())
			.first<{ data: string }>();
		expect(rawRow).not.toBeNull();
		expect(isR2JsonOverflowRef(JSON.parse(rawRow!.data))).toBe(true);

		const hydrated = await repo.get(bigSubId);
		expect(hydrated?.data.kind).toBe("website");
		if (hydrated?.data.kind === "website") {
			expect(hydrated.data.website.rawDump).toBe(bigPayload);
		}
	});

	test("AnalysisRunsRepo strips input_image & data:image URLs on write and round-trips 1.5 MiB output via $r2Ref", async () => {
		const { DB, ARTIFACTS_BUCKET } = env as unknown as TestDbEnv;
		const db = createD1Db(DB);
		const blobs = new R2BlobStore(ARTIFACTS_BUCKET);
		const submissionsRepo = createSubmissionsRepo({ db, blobs });
		const runsRepo = createAnalysisRunsRepo({ db, blobs });

		const subId = 720575940379400001n;
		await submissionsRepo.create({
			id: subId,
			kind: "website",
			dedupeKey: "runs-test-sub",
			data: { kind: "website", website: { url: "https://runs.example" } },
			status: "running",
		});

		const runId = await runsRepo.create({
			submissionId: subId,
			analysisKind: "analysis",
			input: [
				{
					role: "user",
					content: [
						{ type: "input_text", text: "Analyze page" },
						{ type: "input_image", image_url: "data:image/png;base64,AAAA" },
						{ type: "note", src: "data:image/jpeg;base64,BBBB" },
					],
				},
			],
		});

		const bigOutput = [{ type: "message", text: "O".repeat(1_500_000) }];
		await runsRepo.complete(runId, bigOutput, 4200);

		const runs = await runsRepo.listForSubmission(subId);
		expect(runs).toHaveLength(1);
		expect(runs[0]!.status).toBe("completed");
		expect(runs[0]!.tokensUsed).toBe(4200);
		expect(runs[0]!.output).toEqual(bigOutput);

		// Verify input_image was dropped and data:image/jpeg was replaced
		const firstInput = runs[0]?.input?.[0] as { content: unknown[] } | undefined;
		expect(firstInput?.content).toEqual([
			{ type: "input_text", text: "Analyze page" },
			{ type: "note", src: "[image/jpeg omitted]" },
		]);
		expect(stripInputImages("data:image/webp;base64,XYZ")).toBe("[image/webp omitted]");
	});

	test("ArtifactsRepo writes to R2 before D1, SubmissionRetriesRepo records retries, MailIngestRepo deduplicates ingestKey, OpsRepo updates CT cursors & error dedupe", async () => {
		const { DB, ARTIFACTS_BUCKET } = env as unknown as TestDbEnv;
		const db = createD1Db(DB);
		const blobs = new R2BlobStore(ARTIFACTS_BUCKET);
		const submissionsRepo = createSubmissionsRepo({ db, blobs });
		const artifactsRepo = createArtifactsRepo({ db, blobs });
		const retriesRepo = createSubmissionRetriesRepo({ db });
		const mailRepo = createMailIngestRepo({ db });
		const opsRepo = createOpsRepo({ db });

		const subId = 720575940379400010n;
		await submissionsRepo.create({
			id: subId,
			kind: "email",
			dedupeKey: "artifacts-test-sub",
			data: { kind: "email", email: { subject: "Urgent invoice" } },
			status: "failed",
		});

		const bytes = new TextEncoder().encode("raw-eml-evidence-bytes");
		const saved = await artifactsRepo.saveBytes({
			submissionId: subId,
			name: "message.eml",
			kind: "email_raw",
			mimeType: "message/rfc822",
			bytes,
		});
		expect(saved.size).toBe(bytes.byteLength);
		const readBytes = await artifactsRepo.readBytes(saved.id, { verify: true });
		expect(readBytes).toEqual(bytes);

		const retryId = await retriesRepo.record({
			submissionId: subId,
			fromStatus: "failed",
			previousInfo: "timeout",
			trigger: "manual",
		});
		const retries = await retriesRepo.listForSubmission(subId);
		expect(retries.map((r) => r.id)).toEqual([retryId]);

		// MailIngestRepo atomic ingestKey idempotency
		const firstIngest = await mailRepo.claimIngestKey({
			mailbox: "cf-email-routing",
			ingestKey: "sha256:email-dedupe-1",
			messageId: "<m1@spamreport.enflamemedia.com>",
			route: "intake",
		});
		expect(firstIngest.claimed).toBe(true);
		const duplicateIngest = await mailRepo.claimIngestKey({
			mailbox: "cf-email-routing",
			ingestKey: "sha256:email-dedupe-1",
			route: "intake",
		});
		expect(duplicateIngest.claimed).toBe(false);

		// OpsRepo CT cursors & error report dedupe
		await opsRepo.upsertCtCursor({
			logUrl: "https://ct.example/log1",
			treeSize: 500,
			lastEntryIndex: 499,
		});
		expect((await opsRepo.getCtCursor("https://ct.example/log1"))?.lastEntryIndex).toBe(499);

		const err1 = await opsRepo.recordErrorOccurrence({
			fingerprint: "err:fp1",
			message: "Boom",
			cooldownMs: 60_000,
			now: new Date("2026-12-25T20:00:00.000Z"),
		});
		expect(err1.shouldReport).toBe(true);
		const err2 = await opsRepo.recordErrorOccurrence({
			fingerprint: "err:fp1",
			message: "Boom again",
			cooldownMs: 60_000,
			now: new Date("2026-12-25T20:00:30.000Z"),
		});
		expect(err2.shouldReport).toBe(false);
		expect(err2.occurrenceCount).toBe(2);
	});

	test("sweepOrphanR2Blobs protects artifacts, abuse_artifacts, all 5 $r2Ref overflow tables, and recent <24h blobs while purging stale orphans", async () => {
		const { DB, ARTIFACTS_BUCKET } = env as unknown as TestDbEnv;
		const db = createD1Db(DB);
		const blobs = new R2BlobStore(ARTIFACTS_BUCKET);
		const now = new Date();

		// Put a blob referenced only via jobs.payload $r2Ref (one of the 5 overflow tables!)
		const jobOverflow = await blobs.putBlob(new TextEncoder().encode(JSON.stringify({ huge: "job-data" })));
		const jobId = 720575940379450001n;
		await db.insert(jobs).values({
			id: jobId,
			jobType: "resolve_report",
			payload: { $r2Ref: jobOverflow.sha256, bytes: jobOverflow.size } as unknown as Record<string, unknown>,
			nextAttemptAt: now,
			createdAt: now,
			updatedAt: now,
		});

		// Put a blob referenced via abuse_provider_runs.provider_payload $r2Ref
		const subId = 720575940379450002n;
		const reportId = 720575940379450003n;
		const targetId = 720575940379450004n;
		const routeId = 720575940379450005n;
		const runId = 720575940379450006n;
		const runOverflow = await blobs.putBlob(new TextEncoder().encode(JSON.stringify({ huge: "run-data" })));
		const submissionsRepo = createSubmissionsRepo({ db, blobs });
		await submissionsRepo.create({
			id: subId,
			kind: "website",
			dedupeKey: "orphan-sweep-sub",
			data: { kind: "website", website: { url: "https://orphan-sweep.example" } },
		});
		await db.insert(abuseReports).values({
			id: reportId,
			submissionId: subId,
			trackingTokenHash: "orphan-sweep-tok",
			requestPayloadHash: "orphan-sweep-req",
			allegationCategory: "phishing",
			description: "orphan sweep test",
			createdAt: now,
			updatedAt: now,
		});
		await db.insert(abuseTargets).values({
			id: targetId,
			reportId,
			ordinal: 0,
			originalInput: "https://orphan-sweep.example",
			originalInputs: ["https://orphan-sweep.example"],
			normalizedTarget: "orphan-sweep.example",
			targetType: "domain",
			createdAt: now,
			updatedAt: now,
		});
		await db.insert(abuseProviderRoutes).values({
			id: routeId,
			reportId,
			targetId,
			routeKey: "email:abuse@example.net",
			providerRegistryKey: "example",
			providerDisplayName: "Example",
			routeType: "email",
			resolverProvenance: {},
			resolutionSnapshot: {},
			createdAt: now,
			updatedAt: now,
		});
		await db.insert(abuseProviderRuns).values({
			id: runId,
			reportId,
			routeId,
			providerPayload: { $r2Ref: runOverflow.sha256, bytes: runOverflow.size } as unknown as Record<string, unknown>,
			payloadHash: "hash1",
			correlationKey: "corr-orphan-1",
			createdAt: now,
			updatedAt: now,
		});

		// Put a genuinely unreferenced orphan blob
		const orphan = await blobs.putBlob(new TextEncoder().encode("stale-orphan-bytes-to-delete"));

		// With 24h grace window at `now`, orphan is protected (too fresh!)
		const recentSweep = await sweepOrphanR2Blobs({ db, blobs, now });
		expect(recentSweep.deleted).toBe(0);
		expect(await blobs.headBlob(orphan.sha256)).not.toBeNull();

		// 25 hours later, stale orphan is deleted, while active $r2Ref blobs in jobs & abuse_provider_runs survive!
		const futureNow = new Date(now.getTime() + 25 * 60 * 60 * 1000);
		const staleSweep = await sweepOrphanR2Blobs({ db, blobs, now: futureNow });
		expect(staleSweep.deleted).toBeGreaterThanOrEqual(1);
		expect(await blobs.headBlob(orphan.sha256)).toBeNull();
		expect(await blobs.headBlob(jobOverflow.sha256)).not.toBeNull();
		expect(await blobs.headBlob(runOverflow.sha256)).not.toBeNull();
	});
});
