import { env } from "cloudflare:test";
import {
	createAbuseRepo,
	createCampaignRepo,
	createD1Db,
	createSubmissionsRepo,
	MemoryDistributedLock,
	R2BlobStore,
} from "@phishing/db";
import { applyD1Migrations } from "@phishing/db/test-helpers";
import type { CloudflareEnv, QueueJobMessage } from "@phishing/shared";
import { generateId } from "@phishing/shared";
import { beforeAll, describe, expect, it, vi } from "vitest";
import { createApiApp } from "../../app";

const OPERATOR_PW = "super-secret-operator-password-1234";
const BASIC_AUTH = `Basic ${btoa(`operator:${OPERATOR_PW}`)}`;

function makeTestEnv(overrides: Partial<CloudflareEnv> = {}) {
	const base = env as unknown as CloudflareEnv;
	const priority: QueueJobMessage[] = [];
	const bulk: QueueJobMessage[] = [];
	const visit: QueueJobMessage[] = [];

	const makeQueue = (sink: QueueJobMessage[]) =>
		({
			send: vi.fn(async (body: QueueJobMessage) => {
				sink.push(body);
			}),
			sendBatch: vi.fn(async () => {}),
		}) as unknown as Queue<QueueJobMessage>;

	const testEnv: CloudflareEnv = {
		...base,
		ENVIRONMENT: "development",
		SITE_URL: "https://spamreport.enflamemedia.com",
		OPERATOR_PASSWORD: OPERATOR_PW,
		REFERRAL_COMPLAINANT_NAME: "Max Müller — Enflame Media GmbH",
		REFERRAL_COMPLAINANT_ADDRESS: "Königstraße 42, 70173 Stuttgart, Deutschland",
		REFERRAL_COMPLAINANT_PHONE: "+49 711 123456",
		PRIORITY_QUEUE: makeQueue(priority),
		BULK_QUEUE: makeQueue(bulk),
		VISIT_QUEUE: makeQueue(visit),
		...overrides,
	};

	return { testEnv, priority, bulk, visit };
}

function makeFakeExecutionCtx(): ExecutionContext {
	return {
		waitUntil() {},
		passThroughOnException() {},
		props: {},
	} as unknown as ExecutionContext;
}

describe("Task 12 (PSH-12): Operator OpenAPI Routes & Workers-Safe MJP PDF", () => {
	beforeAll(async () => {
		const base = env as unknown as CloudflareEnv;
		await applyD1Migrations(base.DB);
	});

	it("rejects unauthenticated requests across all 21 /api/operator/* routes with 401 no-store and no WWW-Authenticate, and blocks cross-origin cookie mutations with 403", async () => {
		const app = createApiApp();
		const { testEnv } = makeTestEnv();
		const fakeId = generateId().toString();

		const allOperatorRoutes: Array<{ method: string; path: string }> = [
			{ method: "GET", path: "/api/operator/brands" },
			{ method: "GET", path: "/api/operator/brands/acme" },
			{ method: "POST", path: "/api/operator/brands/discover" },
			{ method: "GET", path: "/api/operator/campaigns" },
			{ method: "GET", path: `/api/operator/campaigns/${fakeId}` },
			{ method: "POST", path: "/api/operator/campaigns/rebuild" },
			{ method: "POST", path: `/api/operator/campaigns/${fakeId}/brand-reports` },
			{ method: "POST", path: `/api/operator/campaigns/${fakeId}/sharing` },
			{ method: "POST", path: `/api/operator/campaigns/${fakeId}/referrals` },
			{ method: "GET", path: `/api/operator/referral-attachments/${fakeId}` },
			{ method: "GET", path: `/api/operator/campaigns/${fakeId}/mjp` },
			{ method: "GET", path: `/api/operator/campaigns/${fakeId}/mjp/pdf/complaint` },
			{ method: "GET", path: "/api/operator/mjp/recipients" },
			{ method: "GET", path: "/api/operator/mjp/session" },
			{ method: "GET", path: `/api/operator/drafted-mails/${fakeId}` },
			{ method: "GET", path: "/api/operator/escalation-plan" },
			{ method: "GET", path: "/api/operator/escalation-steps" },
			{ method: "GET", path: `/api/operator/malware-proof/${fakeId}` },
			{ method: "GET", path: "/api/operator/retries" },
			{ method: "GET", path: "/api/operator/retracted-site-groups" },
			{ method: "POST", path: `/api/operator/submissions/${fakeId}/retraction` },
			{ method: "GET", path: "/api/operator/watches" },
			{ method: "DELETE", path: `/api/operator/watches/${fakeId}` },
		];

		for (const route of allOperatorRoutes) {
			const res = await app.fetch(
				new Request(`https://spamreport.enflamemedia.com${route.path}`, { method: route.method }),
				testEnv,
				makeFakeExecutionCtx(),
			);
			expect(res.status, `${route.method} ${route.path}`).toBe(401);
			expect(res.headers.get("cache-control")).toBe("no-store");
			expect(res.headers.get("www-authenticate")).toBeNull();
		}

		// Obtain a real host-only operator session cookie
		const loginRes = await app.fetch(
			new Request("https://spamreport.enflamemedia.com/api/auth/login", {
				method: "POST",
				headers: { "content-type": "application/json" },
				body: JSON.stringify({ password: OPERATOR_PW }),
			}),
			testEnv,
			makeFakeExecutionCtx(),
		);
		expect(loginRes.status).toBe(200);
		const cookiePair = (loginRes.headers.get("set-cookie") ?? "").split(";")[0]!;

		// Cross-origin cookie mutation MUST fail with 403 CSRF_FORBIDDEN
		const csrfRes = await app.fetch(
			new Request("https://spamreport.enflamemedia.com/api/operator/campaigns/rebuild", {
				method: "POST",
				headers: {
					cookie: cookiePair,
					origin: "https://evil.example",
					"content-type": "application/json",
				},
				body: JSON.stringify({}),
			}),
			testEnv,
			makeFakeExecutionCtx(),
		);
		expect(csrfRes.status).toBe(403);
		expect(csrfRes.headers.get("cache-control")).toBe("no-store");

		// Same-origin cookie mutation succeeds
		const okRes = await app.fetch(
			new Request("https://spamreport.enflamemedia.com/api/operator/campaigns/rebuild", {
				method: "POST",
				headers: {
					cookie: cookiePair,
					origin: "https://spamreport.enflamemedia.com",
					"content-type": "application/json",
				},
				body: JSON.stringify({}),
			}),
			testEnv,
			makeFakeExecutionCtx(),
		);
		expect(okRes.status).toBe(202);
	});

	it("executes authenticated brands, campaigns, approvals, retractions, watches, and MJP PDF workflows with queue dispatch", async () => {
		const app = createApiApp();
		const { testEnv, priority, bulk } = makeTestEnv();
		const db = createD1Db(testEnv.DB);
		const blobs = new R2BlobStore(testEnv.ARTIFACTS_BUCKET);
		const locks = new MemoryDistributedLock();
		const submissionsRepo = createSubmissionsRepo({ db, blobs });
		const abuseRepo = createAbuseRepo({ db, blobs, locks });
		const campaignRepo = createCampaignRepo({ db, locks });

		const headers = { authorization: BASIC_AUTH, "content-type": "application/json" };

		// 1. Brands CRUD + discover -> BULK_QUEUE
		const createBrandRes = await app.fetch(
			new Request("https://spamreport.enflamemedia.com/api/operator/brands", {
				method: "POST",
				headers,
				body: JSON.stringify({
					id: "sparkasse-de",
					name: "Sparkasse",
					domains: ["sparkasse.de"],
					channel: { kind: "email", address: "phishing@sparkasse.de" },
					confidence: "verified",
					source: "https://sparkasse.de/sicherheit",
					quote: "Melden Sie Phishing-E-Mails",
					reason: "Initial operator entry",
				}),
			}),
			testEnv,
			makeFakeExecutionCtx(),
		);
		expect(createBrandRes.status).toBe(201);

		const discoverRes = await app.fetch(
			new Request("https://spamreport.enflamemedia.com/api/operator/brands/discover", {
				method: "POST",
				headers,
				body: JSON.stringify({ domain: "deutsche-bank.de", brandName: "Deutsche Bank" }),
			}),
			testEnv,
			makeFakeExecutionCtx(),
		);
		expect(discoverRes.status).toBe(202);
		expect(bulk.some((m) => m.jobType === "discover_brand_channel")).toBe(true);

		// 2. Seed submission + report + campaign + drafted route + referral attachment
		const sub = await submissionsRepo.create({
			kind: "website",
			dedupeKey: `op-sub-${generateId().toString()}`,
			siteGroup: "sparkasse-fake-prüfen.example",
			title: "Sparkasse Überprüfung — Sicherheitsprüfung",
			status: "reported",
			data: { kind: "website", website: { url: "https://sparkasse-fake.example/login" } },
		});
		const { report, targets } = await abuseRepo.createReportWithTargets({
			submissionId: sub.id,
			trackingTokenHash: `tok-${generateId().toString()}`,
			requestPayloadHash: "req-hash",
			allegationCategory: "phishing",
			description: "Betrügerische Sparkasse-Phishingseite für Zugangsdaten",
			targets: [
				{
					ordinal: 0,
					originalInput: "https://sparkasse-fake.example/login",
					originalInputs: ["https://sparkasse-fake.example/login"],
					normalizedTarget: "sparkasse-fake.example",
					targetType: "domain",
				},
			],
		});
		const route = await abuseRepo.createRoute({
			reportId: report.id,
			targetId: targets[0]!.id,
			routeKey: `email:abuse@registrar.example:${generateId().toString()}`,
			providerRegistryKey: "registrar-example",
			providerDisplayName: "Example Registrar",
			routeType: "email",
			verifiedEmail: "abuse@registrar.example",
			resolverProvenance: { source: "rdap" },
			resolutionSnapshot: { draftSubject: "Phishing Takedown Request", draftBody: "Please suspend." },
			status: "awaiting_approval",
		});
		const refArt = await abuseRepo.saveAbuseArtifact({
			reportId: report.id,
			kind: "referral_pdf",
			name: "beweis.txt",
			mimeType: "text/plain",
			bytes: new TextEncoder().encode("Beweismittel für Strafanzeige"),
		});
		const campaign = await campaignRepo.createCampaign({
			title: "Sparkasse Phishing-Kampagne (Übersicht & Straße)",
			summary: "Koordinierte Phishing-Infrastruktur gegen Bankkunden in Deutschland.",
		});
		await campaignRepo.addMember({ campaignId: campaign.id, submissionId: sub.id, reportId: report.id });

		// 3. Approve drafted mail -> CAS transition + enqueues send_email on PRIORITY_QUEUE; second approve -> 409
		const approveRes = await app.fetch(
			new Request(`https://spamreport.enflamemedia.com/api/operator/drafted-mails/${route.id.toString()}`, {
				method: "POST",
				headers,
				body: JSON.stringify({ action: "approve", subject: "Updated Phishing Takedown" }),
			}),
			testEnv,
			makeFakeExecutionCtx(),
		);
		expect(approveRes.status).toBe(200);
		expect(priority.some((m) => m.jobType === "send_email")).toBe(true);

		const doubleApprove = await app.fetch(
			new Request(`https://spamreport.enflamemedia.com/api/operator/drafted-mails/${route.id.toString()}`, {
				method: "POST",
				headers,
				body: JSON.stringify({ action: "approve" }),
			}),
			testEnv,
			makeFakeExecutionCtx(),
		);
		expect(doubleApprove.status).toBe(409);

		// 4. Campaign sharing (PRIORITY_QUEUE) & brand-reports (BULK_QUEUE) & referral attachment download
		const shareRes = await app.fetch(
			new Request(`https://spamreport.enflamemedia.com/api/operator/campaigns/${campaign.id.toString()}/sharing`, {
				method: "POST",
				headers,
				body: JSON.stringify({ channel: "apwg" }),
			}),
			testEnv,
			makeFakeExecutionCtx(),
		);
		expect(shareRes.status).toBe(202);
		expect(priority.some((m) => m.jobType === "share_campaign")).toBe(true);

		const brandRepRes = await app.fetch(
			new Request(
				`https://spamreport.enflamemedia.com/api/operator/campaigns/${campaign.id.toString()}/brand-reports`,
				{
					method: "POST",
					headers,
					body: JSON.stringify({ ownerIds: ["sparkasse-de"] }),
				},
			),
			testEnv,
			makeFakeExecutionCtx(),
		);
		expect(brandRepRes.status).toBe(202);
		expect(bulk.some((m) => m.jobType === "send_brand_reports")).toBe(true);

		const attRes = await app.fetch(
			new Request(`https://spamreport.enflamemedia.com/api/operator/referral-attachments/${refArt.id.toString()}`, {
				headers: { authorization: BASIC_AUTH },
			}),
			testEnv,
			makeFakeExecutionCtx(),
		);
		expect(attRes.status).toBe(200);
		expect(await attRes.text()).toContain("Beweismittel");

		// 5. MJP session (never exposes secrets in GET!) + MJP PDF with German umlauts (äöüß)
		const saveSessRes = await app.fetch(
			new Request("https://spamreport.enflamemedia.com/api/operator/mjp/session", {
				method: "POST",
				headers,
				body: JSON.stringify({
					jsessionId: "SECRET_JSESSION_999",
					xsrfToken: "SECRET_XSRF_888",
					userDisplayName: "Max Müller",
				}),
			}),
			testEnv,
			makeFakeExecutionCtx(),
		);
		expect(saveSessRes.status).toBe(200);

		const getSessRes = await app.fetch(
			new Request("https://spamreport.enflamemedia.com/api/operator/mjp/session", {
				headers: { authorization: BASIC_AUTH },
			}),
			testEnv,
			makeFakeExecutionCtx(),
		);
		expect(getSessRes.status).toBe(200);
		const sessText = await getSessRes.text();
		expect(sessText).toContain("Max Müller");
		expect(sessText).not.toContain("SECRET_JSESSION_999");
		expect(sessText).not.toContain("SECRET_XSRF_888");

		const pdfRes = await app.fetch(
			new Request(
				`https://spamreport.enflamemedia.com/api/operator/campaigns/${campaign.id.toString()}/mjp/pdf/complaint`,
				{
					headers: { authorization: BASIC_AUTH },
				},
			),
			testEnv,
			makeFakeExecutionCtx(),
		);
		expect(pdfRes.status).toBe(200);
		expect(pdfRes.headers.get("content-type")).toBe("application/pdf");
		const pdfBytes = new Uint8Array(await pdfRes.arrayBuffer());
		expect(new TextDecoder("latin1").decode(pdfBytes.slice(0, 5))).toBe("%PDF-");
		expect(pdfBytes.byteLength).toBeGreaterThan(500);

		// 6. Watches CRUD + Submission retraction
		const watchRes = await app.fetch(
			new Request("https://spamreport.enflamemedia.com/api/operator/watches", {
				method: "POST",
				headers,
				body: JSON.stringify({ url: "https://short.example/abc", note: "Suspicious redirector", intervalHours: 6 }),
			}),
			testEnv,
			makeFakeExecutionCtx(),
		);
		expect(watchRes.status).toBe(201);
		const createdWatch = await watchRes.json<{ id: string }>();

		const patchWatch = await app.fetch(
			new Request(`https://spamreport.enflamemedia.com/api/operator/watches/${createdWatch.id}`, {
				method: "PATCH",
				headers,
				body: JSON.stringify({ note: "Updated note", intervalHours: 12 }),
			}),
			testEnv,
			makeFakeExecutionCtx(),
		);
		expect(patchWatch.status).toBe(200);

		const retractRes = await app.fetch(
			new Request(`https://spamreport.enflamemedia.com/api/operator/submissions/${sub.id.toString()}/retraction`, {
				method: "POST",
				headers,
				body: JSON.stringify({ reason: "False positive verified by operator" }),
			}),
			testEnv,
			makeFakeExecutionCtx(),
		);
		expect(retractRes.status).toBe(200);
		const updatedSub = await submissionsRepo.get(sub.id);
		expect(updatedSub?.status).toBe("retracted");
		expect(await abuseRepo.isSiteGroupRetracted("sparkasse-fake-prüfen.example")).toBe(true);
	});
});
