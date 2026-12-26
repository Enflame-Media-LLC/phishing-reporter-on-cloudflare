import { env } from "cloudflare:test";
import {
	createAbuseRepo,
	createCampaignRepo,
	createD1Db,
	createOpsRepo,
	MemoryDistributedLock,
	R2BlobStore,
} from "@phishing/db";
import { applyD1Migrations } from "@phishing/db/test-helpers";
import type { CloudflareEnv, QueueJobMessage } from "@phishing/shared";
import { generateId } from "@phishing/shared";
import { beforeAll, describe, expect, it, vi } from "vitest";
import { handleScheduled, MAX_NRD_BATCH_DOMAINS, SUPPORTED_CRONS } from "./index";

async function gzipString(text: string): Promise<Uint8Array> {
	const cs = new CompressionStream("gzip");
	const writer = cs.writable.getWriter();
	await writer.write(new TextEncoder().encode(text));
	await writer.close();
	return new Uint8Array(await new Response(cs.readable).arrayBuffer());
}

describe("Task 18 (PSH-18): 3 Cloudflare Cron Triggers (D1 CT cursors, 0-watch short-circuit, 25-domain NRD fan-out)", () => {
	beforeAll(async () => {
		const base = env as unknown as CloudflareEnv;
		await applyD1Migrations(base.DB);
	});

	it("exposes strictly 3 Cron schedules (no 1-minute cron) and short-circuits CT + NRD with 0 fetches when active watches == 0", async () => {
		expect(SUPPORTED_CRONS).toEqual(["*/5 * * * *", "0 */6 * * *", "0 3 * * *"]);
		expect(SUPPORTED_CRONS.includes("* * * * *" as never)).toBe(false);

		const base = env as unknown as CloudflareEnv;
		const kvPutSpy = vi.fn();
		const fetchSpy = vi.fn();
		const testEnv: CloudflareEnv = {
			...base,
			CT_TAILER_ENABLED: "true",
			NRD_WATCHER_ENABLED: "true",
			APP_CACHE_KV: {
				get: vi.fn(async () => null),
				put: kvPutSpy,
				delete: vi.fn(),
			} as unknown as KVNamespace,
		};

		const fiveMin = await handleScheduled(
			{ cron: "*/5 * * * *", scheduledTime: Date.now() } as ScheduledController,
			testEnv,
			{ fetchImpl: fetchSpy },
		);
		expect(fiveMin.ct?.skipped).toBe(true);
		expect(fetchSpy).toHaveBeenCalledTimes(0);
		expect(kvPutSpy).toHaveBeenCalledTimes(0);

		const sixHour = await handleScheduled(
			{ cron: "0 */6 * * *", scheduledTime: Date.now() } as ScheduledController,
			testEnv,
			{ fetchImpl: fetchSpy },
		);
		expect(sixHour.nrd?.skipped).toBe(true);
		expect(fetchSpy).toHaveBeenCalledTimes(0);
	});

	it("persists CT cursors in D1 ct_log_cursors (0 KV writes) and fans NRD gzip domains onto BULK_QUEUE in <= 25-domain batches", async () => {
		const base = env as unknown as CloudflareEnv;
		const db = createD1Db(base.DB);
		const blobs = new R2BlobStore(base.ARTIFACTS_BUCKET);
		const locks = new MemoryDistributedLock();
		const abuseRepo = createAbuseRepo({ db, blobs, locks });
		const campaignRepo = createCampaignRepo({ db, locks });
		const opsRepo = createOpsRepo({ db });

		// Seed an active campaign + watch so CT & NRD run!
		await campaignRepo.createCampaign({ title: "Active Watch Campaign" });
		await abuseRepo.enqueueJob({
			jobType: "watch_redirector",
			payload: { url: "https://watch-seed.example/a" },
			dedupeKey: `watch-seed-${generateId().toString()}`,
		});

		const bulkMessages: QueueJobMessage[] = [];
		const kvPutSpy = vi.fn(async () => {});
		const testEnv: CloudflareEnv = {
			...base,
			CT_TAILER_ENABLED: "true",
			NRD_WATCHER_ENABLED: "true",
			APP_CACHE_KV: {
				get: vi.fn(async () => null),
				put: kvPutSpy,
				delete: vi.fn(),
			} as unknown as KVNamespace,
			BULK_QUEUE: {
				send: vi.fn(async (msg: QueueJobMessage) => {
					bulkMessages.push(msg);
				}),
				sendBatch: vi.fn(),
			} as unknown as Queue<QueueJobMessage>,
			PRIORITY_QUEUE: {
				send: vi.fn(async () => {}),
				sendBatch: vi.fn(),
			} as unknown as Queue<QueueJobMessage>,
		};

		// 1. 5-min CT tick writes cursor to D1 ct_log_cursors with 0 KV writes!
		const ctFetch = vi.fn(async () =>
			Response.json({
				tree_size: 5000,
				entries: [],
			}),
		);
		const ctRes = await handleScheduled(
			{ cron: "*/5 * * * *", scheduledTime: Date.now() } as ScheduledController,
			testEnv,
			{ fetchImpl: ctFetch as unknown as typeof fetch },
		);
		expect(ctRes.ct?.skipped).toBe(false);
		expect(kvPutSpy).toHaveBeenCalledTimes(0); // ZERO KV writes for CT cursors!
		const cursors = await opsRepo.listCtCursors();
		expect(cursors.length).toBeGreaterThanOrEqual(1);
		expect(cursors[0]?.treeSize).toBe(5000);

		// 2. 6-hour NRD tick decompresses gzip via Web DecompressionStream and fans 60 domains into 3 batches (25 + 25 + 10 <= 25/msg)!
		expect(MAX_NRD_BATCH_DOMAINS).toBe(25);
		const sixtyDomains = Array.from({ length: 60 }, (_, i) => `nrd-domain-${i}.example`).join("\n");
		const gzBytes = await gzipString(sixtyDomains);
		const nrdFetch = vi.fn(async () => {
			return new Response(new Uint8Array(gzBytes), {
				status: 200,
				headers: { etag: '"nrd-etag-v1"', "content-type": "application/gzip" },
			});
		});

		const nrdRes = await handleScheduled(
			{ cron: "0 */6 * * *", scheduledTime: Date.now() } as ScheduledController,
			testEnv,
			{ fetchImpl: nrdFetch as unknown as typeof fetch },
		);
		expect(nrdRes.nrd?.skipped).toBe(false);
		expect(nrdRes.nrd?.batchesEnqueued).toBe(3); // ceil(60 / 25) = 3 batches
		expect(bulkMessages.filter((m) => m.jobType === "nrd_ns_lookup_batch")).toHaveLength(3);

		// 3. Daily 03:00 UTC maintenance sweeps orphans cleanly
		const dailyRes = await handleScheduled(
			{ cron: "0 3 * * *", scheduledTime: Date.now() } as ScheduledController,
			testEnv,
		);
		expect(dailyRes.maintenance?.orphanSweepRan).toBe(true);
	});
});
