import { env } from "cloudflare:test";
import { beforeAll, describe, expect, test } from "vitest";
import { createD1Db } from "../client";
import { MemoryDistributedLock } from "../locks";
import { isR2JsonOverflowRef, R2BlobStore } from "../storage";
import { applyD1Migrations } from "../test_helpers";
import {
	createAbuseRepo,
	createBrandReportRepo,
	createCampaignRepo,
	createFaviconRepo,
	createLivenessRepo,
	createMjpRepo,
	createSubmissionsRepo,
} from "./index";

interface TestDbEnv {
	DB: D1Database;
	ARTIFACTS_BUCKET: R2Bucket;
}

describe("Task 5 (PSH-5): Abuse, Campaign, Brand, Liveness, Favicon & MJP D1 Batch/CAS repositories", () => {
	beforeAll(async () => {
		const { DB } = env as unknown as TestDbEnv;
		await applyD1Migrations(DB);
	});

	test("enforces concurrent CAS exclusivity on transitionRouteStatus & startProviderSubmission and rolls back failed batches", async () => {
		const { DB, ARTIFACTS_BUCKET } = env as unknown as TestDbEnv;
		const db = createD1Db(DB);
		const blobs = new R2BlobStore(ARTIFACTS_BUCKET);
		const locks = new MemoryDistributedLock();
		const abuse = createAbuseRepo({ db, blobs, locks });

		const created = await abuse.createReportWithTargets({
			trackingTokenHash: "cas-track-1",
			idempotencyKey: "cas-idem-1",
			requestPayloadHash: "cas-req-1",
			allegationCategory: "phishing",
			description: "CAS concurrency test",
			targets: [
				{
					ordinal: 0,
					originalInput: "https://cas-evil.example/login",
					originalInputs: ["https://cas-evil.example/login"],
					normalizedTarget: "cas-evil.example",
					targetType: "domain",
				},
			],
		});
		expect(created.report.status).toBe("accepted");
		expect(created.targets).toHaveLength(1);

		const route = await abuse.createRoute({
			reportId: created.report.id,
			targetId: created.targets[0]!.id,
			routeKey: "portal:cloudflare",
			providerRegistryKey: "cloudflare",
			providerDisplayName: "Cloudflare",
			routeType: "provider_submission",
			status: "queued",
			resolverProvenance: { source: "rdap" },
			resolutionSnapshot: { ns: ["ns1.cloudflare.com"] },
		});

		// Fire two simultaneous CAS transitions from queued -> running
		const [r1, r2] = await Promise.all([
			abuse.transitionRouteStatus({
				routeId: route.id,
				fromStatuses: ["queued"],
				toStatus: "running",
			}),
			abuse.transitionRouteStatus({
				routeId: route.id,
				fromStatuses: ["queued"],
				toStatus: "running",
			}),
		]);
		const winners = [r1, r2].filter((r) => r.transitioned);
		const losers = [r1, r2].filter((r) => !r.transitioned);
		expect(winners).toHaveLength(1);
		expect(losers).toHaveLength(1);
		expect(losers[0]!.currentStatus).toBe("running");

		// Provider submission boundary CAS: pending -> task_started
		const run = await abuse.createProviderRun({
			reportId: created.report.id,
			routeId: route.id,
			providerPayload: { target: "cas-evil.example", bigBlob: "P".repeat(1_500_000) },
			payloadHash: "payload-hash-big-1",
			correlationKey: "corr-big-1",
		});

		// Verify 1.5 MiB providerPayload spilled into R2 $r2Ref and hydrates back identically
		const rawRun = await DB.prepare("SELECT provider_payload FROM abuse_provider_runs WHERE id = ?")
			.bind(run.id.toString())
			.first<{ provider_payload: string }>();
		expect(isR2JsonOverflowRef(JSON.parse(rawRun!.provider_payload))).toBe(true);
		const hydratedRun = await abuse.getProviderRun(run.id);
		expect(hydratedRun?.providerPayload.bigBlob).toBe("P".repeat(1_500_000));

		const [s1, s2] = await Promise.all([abuse.startProviderSubmission(run.id), abuse.startProviderSubmission(run.id)]);
		expect([s1.transitioned, s2.transitioned].filter(Boolean)).toHaveLength(1);

		// Verify db.batch() atomicity rollback when a later statement violates UNIQUE constraint
		await expect(
			abuse.createReportWithTargets({
				trackingTokenHash: "cas-track-rollback",
				idempotencyKey: "cas-idem-1", // duplicate idempotencyKey forces constraint violation!
				requestPayloadHash: "cas-req-2",
				allegationCategory: "phishing",
				description: "Should roll back",
				targets: [
					{
						ordinal: 0,
						originalInput: "https://rollback.example",
						originalInputs: ["https://rollback.example"],
						normalizedTarget: "rollback.example",
						targetType: "domain",
					},
				],
			}),
		).rejects.toThrow();

		const rolledBack = await DB.prepare("SELECT id FROM abuse_reports WHERE tracking_token_hash = ?")
			.bind("cas-track-rollback")
			.first();
		expect(rolledBack).toBeNull();
	});

	test("chunks 120-ID report lookups, overflows 1.5 MiB job payload, and isolates provider_login_sessions from abuse_events", async () => {
		const { DB, ARTIFACTS_BUCKET } = env as unknown as TestDbEnv;
		const db = createD1Db(DB);
		const blobs = new R2BlobStore(ARTIFACTS_BUCKET);
		const locks = new MemoryDistributedLock();
		const abuse = createAbuseRepo({ db, blobs, locks });

		const reportIds: bigint[] = [];
		for (let i = 0; i < 120; i++) {
			const res = await abuse.createReportWithTargets({
				trackingTokenHash: `bulk-rep-${i}`,
				requestPayloadHash: `bulk-req-${i}`,
				allegationCategory: "phishing",
				description: `Bulk report ${i}`,
				targets: [],
			});
			reportIds.push(res.report.id);
		}
		const fetched = await abuse.getManyReports(reportIds);
		expect(fetched).toHaveLength(120);

		// 1.5 MiB jobs.payload overflow round-trip
		const bigJob = await abuse.enqueueJob({
			jobType: "investigate_report",
			reportId: reportIds[0],
			payload: { evidenceHtml: "J".repeat(1_500_000) },
		});
		const hydratedJob = await abuse.getJob(bigJob.id);
		expect(hydratedJob?.payload?.evidenceHtml).toBe("J".repeat(1_500_000));

		// Provider login session stays isolated from abuse_events
		await abuse.upsertLoginSession({
			sessionKey: "cloudflare:primary",
			session: { cookie: "SUPER_SECRET_SESSION_TOKEN" },
			expiresAt: Date.now() + 3_600_000,
		});
		const session = await abuse.getLoginSession("cloudflare:primary");
		expect(session?.session?.cookie).toBe("SUPER_SECRET_SESSION_TOKEN");
		const events = await abuse.listEvents(reportIds[0]!);
		const serializedEvents = JSON.stringify(events, (_key, val) => (typeof val === "bigint" ? val.toString() : val));
		expect(serializedEvents).not.toContain("SUPER_SECRET_SESSION_TOKEN");
	});

	test("Campaign, BrandReport, Liveness, Favicon, and MJP repositories persist and claim cleanly on D1", async () => {
		const { DB, ARTIFACTS_BUCKET } = env as unknown as TestDbEnv;
		const db = createD1Db(DB);
		const blobs = new R2BlobStore(ARTIFACTS_BUCKET);
		const locks = new MemoryDistributedLock();
		const submissionsRepo = createSubmissionsRepo({ db, blobs });
		const abuse = createAbuseRepo({ db, blobs, locks });
		const campaignsRepo = createCampaignRepo({ db, locks });
		const brandRepo = createBrandReportRepo({ db });
		const livenessRepo = createLivenessRepo({ db });
		const faviconRepo = createFaviconRepo({ db });
		const mjpRepo = createMjpRepo({ db });

		const sub = await submissionsRepo.create({
			kind: "website",
			dedupeKey: "m2-domain-repo-sub",
			data: { kind: "website", website: { url: "https://camp-evil.example" } },
			status: "reported",
		});
		const rep = await abuse.createReportWithTargets({
			submissionId: sub.id,
			trackingTokenHash: "camp-track-1",
			requestPayloadHash: "camp-req-1",
			allegationCategory: "phishing",
			description: "Campaign member report",
			targets: [
				{
					ordinal: 0,
					originalInput: "https://camp-evil.example",
					originalInputs: ["https://camp-evil.example"],
					normalizedTarget: "camp-evil.example",
					targetType: "domain",
				},
			],
		});

		// Campaign
		const campaign = await campaignsRepo.createCampaign({ title: "Bank Phish Wave", summary: "Targets users." });
		await campaignsRepo.addMember({ campaignId: campaign.id, submissionId: sub.id, reportId: rep.report.id });
		const members = await campaignsRepo.listMembers(campaign.id);
		expect(members).toHaveLength(1);
		expect(members[0]!.submissionId).toBe(sub.id);

		// BrandReport
		await brandRepo.upsertOwner({
			id: "acme-bank",
			name: "Acme Bank",
			domains: ["acmebank.example"],
			channel: { kind: "email", address: "phishing@acmebank.example" },
			confidence: "verified",
			source: "https://acmebank.example/security",
			quote: "Report phishing to phishing@acmebank.example",
			actor: "operator",
			reason: "initial seed",
		});
		const owner = await brandRepo.findOwnerByDomain("acmebank.example");
		expect(owner?.id).toBe("acme-bank");

		// Liveness
		await livenessRepo.recordCheck({
			reportId: rep.report.id,
			targetId: rep.targets[0]!.id,
			url: "https://camp-evil.example",
			state: "domain_suspended",
			domainStatuses: ["clientHold"],
			checkedAt: new Date("2026-12-25T21:00:00.000Z"),
		});
		const checks = await livenessRepo.listChecksForTarget(rep.targets[0]!.id);
		expect(checks).toHaveLength(1);
		expect(checks[0]!.state).toBe("domain_suspended");

		// Favicon CAS claim
		const now = new Date("2026-12-25T21:00:00.000Z");
		await faviconRepo.enqueueRefresh("cloudflare.com", now);
		const claim1 = await faviconRepo.claimDue("cloudflare.com", now, 60_000);
		const claim2 = await faviconRepo.claimDue("cloudflare.com", now, 60_000);
		expect(claim1).toBe(true);
		expect(claim2).toBe(false);

		// MJP session + submission CAS
		await mjpRepo.saveSession({
			jsessionId: "JSESS_TEST",
			xsrfToken: "XSRF_TEST",
			status: "active",
			userDisplayName: "Operator",
		});
		const mjpSession = await mjpRepo.getSession();
		expect(mjpSession?.status).toBe("active");
		const filing = await mjpRepo.createSubmission({
			campaignId: campaign.id,
			authorityId: "bka",
			authorityName: "BKA",
			kind: "complaint",
			subject: "Strafanzeige Bank Phish Wave",
		});
		expect(filing.status).toBe("queued");
		const claimedFiling = await mjpRepo.transitionSubmissionStatus(filing.id, ["queued"], "sending");
		expect(claimedFiling.transitioned).toBe(true);
	});
});
