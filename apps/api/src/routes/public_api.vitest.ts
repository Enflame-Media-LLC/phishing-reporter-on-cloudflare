import { env } from "cloudflare:test";
import { createD1Db, createFaviconRepo, createSubmissionsRepo, R2BlobStore } from "@phishing/db";
import { applyD1Migrations } from "@phishing/db/test-helpers";
import type { CloudflareEnv, QueueJobMessage } from "@phishing/shared";
import { generateId } from "@phishing/shared";
import { BlobReader, Uint8ArrayWriter, ZipReader } from "@zip.js/zip.js";
import { beforeAll, describe, expect, it, vi } from "vitest";
import { createApiApp } from "../app";

const OPERATOR_PW = "super-secret-operator-password-1234";

function makeTestEnv(overrides: Partial<CloudflareEnv> = {}): CloudflareEnv {
	const base = env as unknown as CloudflareEnv;
	const sentPriority: QueueJobMessage[] = [];
	const sentBulk: QueueJobMessage[] = [];
	const sentVisit: QueueJobMessage[] = [];

	const makeQueue = (sink: QueueJobMessage[]) =>
		({
			send: vi.fn(async (body: QueueJobMessage) => {
				sink.push(body);
			}),
			sendBatch: vi.fn(async () => {}),
		}) as unknown as Queue<QueueJobMessage>;

	return {
		...base,
		ENVIRONMENT: "development",
		SITE_URL: "https://spamreport.enflamemedia.com",
		OPERATOR_PASSWORD: OPERATOR_PW,
		ABUSE_TRACKING_TOKEN_SECRET: "tracking-secret-1234567890abcdef",
		PUBLIC_FEEDS_ENABLED: "true",
		LOGIN_RATE_LIMITER: { limit: vi.fn(async () => ({ success: true })) },
		SUBMISSION_RATE_LIMITER: { limit: vi.fn(async () => ({ success: true })) },
		PRIORITY_QUEUE: makeQueue(sentPriority),
		BULK_QUEUE: makeQueue(sentBulk),
		VISIT_QUEUE: makeQueue(sentVisit),
		...overrides,
	};
}

function makeFakeExecutionCtx(): ExecutionContext {
	const pending: Promise<unknown>[] = [];
	return {
		waitUntil(promise: Promise<unknown>) {
			pending.push(promise);
		},
		passThroughOnException() {},
		props: {},
	} as unknown as ExecutionContext;
}

function makeTinyPng(): Uint8Array {
	// Valid 1x1 PNG bytes
	return new Uint8Array([
		0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 0x00, 0x00, 0x00, 0x0d, 0x49, 0x48, 0x44, 0x52, 0x00, 0x00, 0x00,
		0x01, 0x00, 0x00, 0x00, 0x01, 0x08, 0x06, 0x00, 0x00, 0x00, 0x1f, 0x15, 0xc4, 0x89, 0x00, 0x00, 0x00, 0x0a, 0x49,
		0x44, 0x41, 0x54, 0x78, 0x9c, 0x63, 0x00, 0x01, 0x00, 0x00, 0x05, 0x00, 0x01, 0x0d, 0x0a, 0x2d, 0xb4, 0x00, 0x00,
		0x00, 0x00, 0x49, 0x45, 0x4e, 0x44, 0xae, 0x42, 0x60, 0x82,
	]);
}

describe("Task 11 (PSH-11): Unified Hono OpenAPI 3.1 API, Rate Limiters, Streaming ZIP & Edge SEO/OG", () => {
	beforeAll(async () => {
		const base = env as unknown as CloudflareEnv;
		await applyD1Migrations(base.DB);
	});

	it("serves valid OpenAPI 3.1 JSON at /api/openapi.json with unique operationIds and Scalar docs at /api/docs", async () => {
		const app = createApiApp();
		const testEnv = makeTestEnv();

		const specRes = await app.fetch(
			new Request("https://spamreport.enflamemedia.com/api/openapi.json"),
			testEnv,
			makeFakeExecutionCtx(),
		);
		expect(specRes.status).toBe(200);
		const doc = await specRes.json<{
			openapi: string;
			info: { title: string };
			paths: Record<string, Record<string, { operationId?: string }>>;
		}>();
		expect(doc.openapi).toBe("3.1.0");
		expect(doc.info.title).toContain("Phishing Support");

		const seenIds = new Set<string>();
		for (const methods of Object.values(doc.paths)) {
			for (const op of Object.values(methods)) {
				if (op && typeof op === "object" && "operationId" in op) {
					expect(op.operationId).toBeTruthy();
					expect(seenIds.has(op.operationId!)).toBe(false);
					seenIds.add(op.operationId!);
				}
			}
		}
		expect(seenIds.size).toBeGreaterThanOrEqual(12);

		const docsRes = await app.fetch(
			new Request("https://spamreport.enflamemedia.com/api/docs"),
			testEnv,
			makeFakeExecutionCtx(),
		);
		expect(docsRes.status).toBe(200);
		const docsHtml = await docsRes.text();
		expect(docsHtml).toContain("/api/openapi.json");
	});

	it("enforces LOGIN_RATE_LIMITER 429, issues strictly host-only cookies, and validates auth", async () => {
		const app = createApiApp();
		const limitedEnv = makeTestEnv({
			LOGIN_RATE_LIMITER: { limit: vi.fn(async () => ({ success: false })) },
		});

		const limitedRes = await app.fetch(
			new Request("https://spamreport.enflamemedia.com/api/auth/login", {
				method: "POST",
				headers: { "content-type": "application/json", "cf-connecting-ip": "198.51.100.10" },
				body: JSON.stringify({ password: OPERATOR_PW }),
			}),
			limitedEnv,
			makeFakeExecutionCtx(),
		);
		expect(limitedRes.status).toBe(429);

		const testEnv = makeTestEnv();
		const badPwRes = await app.fetch(
			new Request("https://spamreport.enflamemedia.com/api/auth/login", {
				method: "POST",
				headers: { "content-type": "application/json" },
				body: JSON.stringify({ password: "wrong-password-123456" }),
			}),
			testEnv,
			makeFakeExecutionCtx(),
		);
		expect(badPwRes.status).toBe(401);
		expect(badPwRes.headers.get("www-authenticate")).toBeNull();

		const loginRes = await app.fetch(
			new Request("https://spamreport.enflamemedia.com/api/auth/login", {
				method: "POST",
				headers: { "content-type": "application/json" },
				body: JSON.stringify({ password: OPERATOR_PW, next: "/operator/campaigns" }),
			}),
			testEnv,
			makeFakeExecutionCtx(),
		);
		expect(loginRes.status).toBe(200);
		const setCookie = loginRes.headers.get("set-cookie") ?? "";
		expect(setCookie).toContain("phishing_operator_session=");
		expect(setCookie).toContain("HttpOnly");
		expect(setCookie).toContain("Secure");
		expect(setCookie.toLowerCase()).not.toContain("domain=");

		const cookiePair = setCookie.split(";")[0]!;
		const meRes = await app.fetch(
			new Request("https://spamreport.enflamemedia.com/api/auth/me", {
				headers: { cookie: cookiePair },
			}),
			testEnv,
			makeFakeExecutionCtx(),
		);
		expect(meRes.status).toBe(200);
		expect(await meRes.json()).toEqual({ authenticated: true, method: "cookie" });
		expect(meRes.headers.get("cache-control")).toBe("no-store");
	});

	it("enforces SUBMISSION_RATE_LIMITER 429, opt-in Turnstile, 25 MiB email cap, and enqueues jobs", async () => {
		const app = createApiApp();

		const rlEnv = makeTestEnv({
			SUBMISSION_RATE_LIMITER: { limit: vi.fn(async () => ({ success: false })) },
		});
		const rlRes = await app.fetch(
			new Request("https://spamreport.enflamemedia.com/api/submissions/website", {
				method: "POST",
				headers: { "content-type": "application/json" },
				body: JSON.stringify({ url: "https://phish-rl.example/login" }),
			}),
			rlEnv,
			makeFakeExecutionCtx(),
		);
		expect(rlRes.status).toBe(429);

		// Opt-in Turnstile rejects when TURNSTILE_SECRET_KEY is configured and token is missing
		const turnstileEnv = makeTestEnv({ TURNSTILE_SECRET_KEY: "turnstile-test-secret" });
		const tsFail = await app.fetch(
			new Request("https://spamreport.enflamemedia.com/api/submissions/website", {
				method: "POST",
				headers: { "content-type": "application/json" },
				body: JSON.stringify({ url: "https://phish-ts.example/login" }),
			}),
			turnstileEnv,
			makeFakeExecutionCtx(),
		);
		expect(tsFail.status).toBe(403);

		// Website submission creates D1 row + enqueues VISIT_QUEUE
		const testEnv = makeTestEnv();
		const createRes = await app.fetch(
			new Request("https://spamreport.enflamemedia.com/api/submissions/website", {
				method: "POST",
				headers: { "content-type": "application/json", "cf-connecting-ip": "203.0.113.5" },
				body: JSON.stringify({ url: "https://phish-demo.example/verify" }),
			}),
			testEnv,
			makeFakeExecutionCtx(),
		);
		expect(createRes.status).toBe(201);
		const created = await createRes.json<{ id: string; siteGroup: string; status: string }>();
		expect(created.siteGroup).toBe("phish-demo.example");
		expect(testEnv.VISIT_QUEUE?.send).toHaveBeenCalledTimes(1);

		// Public GET strips reporterIp & reporterHeaders
		const detailRes = await app.fetch(
			new Request(`https://spamreport.enflamemedia.com/api/submissions/${created.id}`),
			testEnv,
			makeFakeExecutionCtx(),
		);
		expect(detailRes.status).toBe(200);
		const detailJson = await detailRes.text();
		expect(detailJson).not.toContain("203.0.113.5");
		expect(detailJson).not.toContain("reporterIp");

		// Email submission > 25 MiB rejected with 413 without buffering past cap
		const oversizedStream = new ReadableStream<Uint8Array>({
			start(controller) {
				const chunk = new Uint8Array(1024 * 1024);
				for (let i = 0; i < 26; i++) {
					controller.enqueue(chunk);
				}
				controller.close();
			},
		});
		const bigEmlRes = await app.fetch(
			new Request("https://spamreport.enflamemedia.com/api/submissions/email", {
				method: "POST",
				headers: { "content-type": "message/rfc822" },
				body: oversizedStream,
			}),
			testEnv,
			makeFakeExecutionCtx(),
		);
		expect(bigEmlRes.status).toBe(413);

		// Valid email submission stores in R2 + enqueues PRIORITY_QUEUE
		const emlRes = await app.fetch(
			new Request("https://spamreport.enflamemedia.com/api/submissions/email", {
				method: "POST",
				headers: { "content-type": "message/rfc822" },
				body: "From: bad@evil.example\r\nSubject: Urgent Account Verification\r\n\r\nClick https://evil.example/reset",
			}),
			testEnv,
			makeFakeExecutionCtx(),
		);
		expect(emlRes.status).toBe(201);
		expect(testEnv.PRIORITY_QUEUE?.send).toHaveBeenCalledTimes(1);

		// Retry submission enqueues on queue
		const retryRes = await app.fetch(
			new Request(`https://spamreport.enflamemedia.com/api/submissions/${created.id}/retry`, {
				method: "POST",
			}),
			testEnv,
			makeFakeExecutionCtx(),
		);
		expect(retryRes.status).toBe(202);
		expect(testEnv.VISIT_QUEUE?.send).toHaveBeenCalledTimes(2);
	});

	it("streams artifacts with sandbox CSP, caches level-0 campaign evidence.zip in R2, and serves favicons with 0 env.IMAGES calls", async () => {
		const app = createApiApp();
		const imagesInputSpy = vi.fn();
		const testEnv = makeTestEnv({
			IMAGES: { input: imagesInputSpy } as unknown as ImagesBinding,
		});

		const db = createD1Db(testEnv.DB);
		const blobs = new R2BlobStore(testEnv.ARTIFACTS_BUCKET);
		const submissionsRepo = createSubmissionsRepo({ db, blobs });
		const faviconsRepo = createFaviconRepo({ db });

		const sub = await submissionsRepo.create({
			kind: "website",
			dedupeKey: `zip-site-${generateId().toString()}`,
			siteGroup: "zip-case.example",
			title: 'Fake Bank <script>alert("x")</script>',
			status: "reported",
			data: { kind: "website", website: { url: "https://zip-case.example/login" } },
		});

		// Insert artifact + campaign + report + member
		const { createArtifactsRepo, createAbuseRepo, createCampaignRepo, MemoryDistributedLock } =
			await import("@phishing/db");
		const locks = new MemoryDistributedLock();
		const artifactsRepo = createArtifactsRepo({ db, blobs });
		const abuseRepo = createAbuseRepo({ db, blobs, locks });
		const campaignRepo = createCampaignRepo({ db, locks });

		const pngBytes = makeTinyPng();
		const savedArtifact = await artifactsRepo.saveBytes({
			submissionId: sub.id,
			kind: "screenshot",
			name: "login.png",
			mimeType: "image/png",
			bytes: pngBytes,
		});

		// Artifact streaming check + sandbox CSP
		const artRes = await app.fetch(
			new Request(`https://spamreport.enflamemedia.com/api/artifacts/${savedArtifact.id.toString()}`),
			testEnv,
			makeFakeExecutionCtx(),
		);
		expect(artRes.status).toBe(200);
		expect(artRes.headers.get("content-security-policy")).toContain("sandbox");
		expect(artRes.headers.get("x-content-type-options")).toBe("nosniff");
		expect(new Uint8Array(await artRes.arrayBuffer())).toEqual(pngBytes);

		const { report } = await abuseRepo.createReportWithTargets({
			submissionId: sub.id,
			trackingTokenHash: `hash-${generateId().toString()}`,
			requestPayloadHash: "req-hash",
			allegationCategory: "phishing",
			description: "Credential harvesting page",
			targets: [
				{
					ordinal: 0,
					originalInput: "https://zip-case.example/login",
					originalInputs: ["https://zip-case.example/login"],
					normalizedTarget: "zip-case.example",
					targetType: "domain",
				},
			],
		});
		const campaign = await campaignRepo.createCampaign({
			title: "Banking Credential Campaign",
			summary: "Cluster of 3 credential harvesters",
		});
		await campaignRepo.addMember({ campaignId: campaign.id, submissionId: sub.id, reportId: report.id });

		// Streaming level: 0 evidence.zip + R2 cache check
		const zipRes = await app.fetch(
			new Request(`https://spamreport.enflamemedia.com/api/campaigns/${campaign.id.toString()}/evidence.zip`),
			testEnv,
			makeFakeExecutionCtx(),
		);
		expect(zipRes.status).toBe(200);
		expect(zipRes.headers.get("content-type")).toBe("application/zip");
		const zipBuf = new Uint8Array(await zipRes.arrayBuffer());
		const reader = new ZipReader(new BlobReader(new Blob([zipBuf])));
		const entries = await reader.getEntries();
		expect(entries.length).toBeGreaterThanOrEqual(2); // manifest.json + artifact
		const manifestEntry = entries.find((e) => e.filename === "manifest.json");
		expect(manifestEntry).toBeDefined();
		const manifestBytes = await manifestEntry!.getData!(new Uint8ArrayWriter());
		expect(new TextDecoder().decode(manifestBytes)).toContain("Banking Credential Campaign");
		await reader.close();

		const cachedList = await testEnv.ARTIFACTS_BUCKET.list({
			prefix: `cache/campaigns/${campaign.id.toString()}/`,
		});
		expect(cachedList.objects.length).toBeGreaterThanOrEqual(1);

		// Favicons: 0 env.IMAGES calls!
		await faviconsRepo.saveFound({
			domain: "zip-case.example",
			png: pngBytes,
			version: "v1",
			nextCheckAt: new Date(Date.now() + 86_400_000),
		});
		const favRes = await app.fetch(
			new Request("https://spamreport.enflamemedia.com/api/favicons/zip-case.example"),
			testEnv,
			makeFakeExecutionCtx(),
		);
		expect(favRes.status).toBe(200);
		expect(favRes.headers.get("content-type")).toBe("image/png");
		expect(favRes.headers.get("cache-control")).toContain("max-age=604800");
		expect(imagesInputSpy).toHaveBeenCalledTimes(0);

		// HTMLRewriter dynamic OG meta injection on /submissions/:id & /campaigns/:id
		const subHtmlRes = await app.fetch(
			new Request(`https://spamreport.enflamemedia.com/submissions/${sub.id.toString()}`, {
				headers: { accept: "text/html" },
			}),
			testEnv,
			makeFakeExecutionCtx(),
		);
		expect(subHtmlRes.status).toBe(200);
		const subHtml = await subHtmlRes.text();
		expect(subHtml).not.toContain("<script>alert");
		expect(subHtml).toContain(`https://spamreport.enflamemedia.com/submissions/${sub.id.toString()}/opengraph-image`);
		expect(subHtml).toContain(`https://spamreport.enflamemedia.com/submissions/${sub.id.toString()}`);

		const campHtmlRes = await app.fetch(
			new Request(`https://spamreport.enflamemedia.com/campaigns/${campaign.id.toString()}`, {
				headers: { accept: "text/html" },
			}),
			testEnv,
			makeFakeExecutionCtx(),
		);
		expect(campHtmlRes.status).toBe(200);
		const campHtml = await campHtmlRes.text();
		expect(campHtml).toContain("Banking Credential Campaign");
		expect(campHtml).toContain(`https://spamreport.enflamemedia.com/campaigns/${campaign.id.toString()}`);
	});

	it("serves feeds, robots.txt, sitemap.xml on spamreport.enflamemedia.com, PNG OG cards, and enforces D1 404 before DO instantiation", async () => {
		const app = createApiApp();
		const runHubIdFromName = vi.fn();
		const liveHubIdFromName = vi.fn();
		const testEnv = makeTestEnv({
			RUN_STREAM_HUB: {
				idFromName: runHubIdFromName,
				get: vi.fn(),
			} as unknown as DurableObjectNamespace,
			LIVE_VISIT_HUB: {
				idFromName: liveHubIdFromName,
				get: vi.fn(),
			} as unknown as DurableObjectNamespace,
		});

		const robotsRes = await app.fetch(
			new Request("https://spamreport.enflamemedia.com/robots.txt"),
			testEnv,
			makeFakeExecutionCtx(),
		);
		expect(robotsRes.status).toBe(200);
		const robotsTxt = await robotsRes.text();
		expect(robotsTxt).toContain("Sitemap: https://spamreport.enflamemedia.com/sitemap.xml");

		const sitemapRes = await app.fetch(
			new Request("https://spamreport.enflamemedia.com/sitemap.xml"),
			testEnv,
			makeFakeExecutionCtx(),
		);
		expect(sitemapRes.status).toBe(200);
		expect(await sitemapRes.text()).toContain("https://spamreport.enflamemedia.com/");

		const csvRes = await app.fetch(
			new Request("https://spamreport.enflamemedia.com/feeds/phishing.csv"),
			testEnv,
			makeFakeExecutionCtx(),
		);
		expect(csvRes.status).toBe(200);
		expect(csvRes.headers.get("content-type")).toContain("text/csv");

		const mispRes = await app.fetch(
			new Request("https://spamreport.enflamemedia.com/feeds/misp/manifest.json"),
			testEnv,
			makeFakeExecutionCtx(),
		);
		expect(mispRes.status).toBe(200);

		const ogRes = await app.fetch(
			new Request("https://spamreport.enflamemedia.com/opengraph-image"),
			testEnv,
			makeFakeExecutionCtx(),
		);
		expect(ogRes.status).toBe(200);
		expect(ogRes.headers.get("content-type")).toBe("image/png");
		const ogBytes = new Uint8Array(await ogRes.arrayBuffer());
		expect(Array.from(ogBytes.slice(0, 4))).toEqual([0x89, 0x50, 0x4e, 0x47]);

		// D1 existence pre-check returns 404 WITHOUT instantiating DOs for unknown Snowflake IDs
		const unknownId = generateId().toString();
		const stream404 = await app.fetch(
			new Request(`https://spamreport.enflamemedia.com/api/stream/${unknownId}`),
			testEnv,
			makeFakeExecutionCtx(),
		);
		expect(stream404.status).toBe(404);
		expect(runHubIdFromName).toHaveBeenCalledTimes(0);

		const live404 = await app.fetch(
			new Request(`https://spamreport.enflamemedia.com/api/live/${unknownId}/socket`),
			testEnv,
			makeFakeExecutionCtx(),
		);
		expect(live404.status).toBe(404);
		expect(liveHubIdFromName).toHaveBeenCalledTimes(0);

		// Existing submission returns 426 on plain HTTP GET /api/live/:id/socket
		const db = createD1Db(testEnv.DB);
		const blobs = new R2BlobStore(testEnv.ARTIFACTS_BUCKET);
		const sub = await createSubmissionsRepo({ db, blobs }).create({
			kind: "website",
			dedupeKey: `live-426-${generateId().toString()}`,
			data: { kind: "website", website: { url: "https://live-426.example" } },
		});
		const live426 = await app.fetch(
			new Request(`https://spamreport.enflamemedia.com/api/live/${sub.id.toString()}/socket`),
			testEnv,
			makeFakeExecutionCtx(),
		);
		expect(live426.status).toBe(426);
		expect(liveHubIdFromName).toHaveBeenCalledTimes(0);
	});
});
