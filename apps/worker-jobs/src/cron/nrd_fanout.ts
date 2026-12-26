import { type CoreRuntime, envBool } from "@phishing/core";
import { enqueueJob } from "@phishing/core/queues";
import { type CloudflareEnv, generateId } from "@phishing/shared";
import { countActiveWatches } from "./ct_tick";

/** Capped at 25 domains per message so `max_batch_size: 5` on `psh-bulk-queue` stays <= 125 DoH subrequests/batch. */
export const MAX_NRD_BATCH_DOMAINS = 25;
const NRD_ETAG_KV_KEY = "nrd:daily:etag";
const DEFAULT_NRD_FEED_URL = "https://raw.githubusercontent.com/xRuffKez/NRD/main/lists/1-day_nrd.txt.gz";

export interface NrdFanoutResult {
	skipped: boolean;
	reason?: string;
	domainsParsed: number;
	batchesEnqueued: number;
}

async function gunzipToText(body: ReadableStream<Uint8Array>): Promise<string> {
	const decompressed = body.pipeThrough(
		new DecompressionStream("gzip") as unknown as ReadableWritablePair<Uint8Array, Uint8Array>,
	);
	return new Response(decompressed).text();
}

/**
 * 6-hour NRD daily feed matcher:
 * - Short-circuits with ZERO outbound fetches when `NRD_WATCHER_ENABLED === "false"` OR active watches == 0.
 * - Uses Web-standard `DecompressionStream("gzip")` (zero `node:zlib`) and ETag caching in `APP_CACHE_KV`.
 * - Fans NS-pair lookups onto `BULK_QUEUE` in batches of strictly `<= 25` domains per message.
 */
export async function runNrdFanoutTick(
	runtime: CoreRuntime,
	env: CloudflareEnv,
	options: { fetchImpl?: typeof fetch; feedUrl?: string } = {},
): Promise<NrdFanoutResult> {
	if (!envBool(env as unknown as Record<string, unknown>, "NRD_WATCHER_ENABLED", true)) {
		return { skipped: true, reason: "disabled", domainsParsed: 0, batchesEnqueued: 0 };
	}

	const activeWatches = await countActiveWatches(runtime);
	if (activeWatches === 0) {
		return { skipped: true, reason: "no_active_watches", domainsParsed: 0, batchesEnqueued: 0 };
	}

	const feedUrl = options.feedUrl ?? DEFAULT_NRD_FEED_URL;
	const fetchImpl = options.fetchImpl ?? fetch;
	const prevEtag = runtime.kv ? await runtime.kv.getText(NRD_ETAG_KV_KEY) : null;

	const res = await fetchImpl(feedUrl, {
		headers: prevEtag ? { "if-none-match": prevEtag } : undefined,
	});
	if (res.status === 304) {
		return { skipped: true, reason: "not_modified", domainsParsed: 0, batchesEnqueued: 0 };
	}
	if (!res.ok || !res.body) {
		return { skipped: false, reason: `http_${res.status}`, domainsParsed: 0, batchesEnqueued: 0 };
	}

	const etag = res.headers.get("etag");
	if (etag && runtime.kv) {
		await runtime.kv.setText(NRD_ETAG_KV_KEY, etag, 86_400);
	}

	const contentType = (res.headers.get("content-type") ?? "").toLowerCase();
	const text =
		contentType.includes("gzip") || feedUrl.endsWith(".gz") ? await gunzipToText(res.body) : await res.text();

	const domains = text
		.split(/\r?\n/)
		.map((line) => line.trim().toLowerCase())
		.filter((line) => line.length >= 4 && !line.startsWith("#") && line.includes("."));

	let batchesEnqueued = 0;
	for (let i = 0; i < domains.length; i += MAX_NRD_BATCH_DOMAINS) {
		const slice = domains.slice(i, i + MAX_NRD_BATCH_DOMAINS);
		await enqueueJob(env, runtime.repos.abuse, {
			jobType: "nrd_ns_lookup_batch",
			payload: { domains: slice },
			dedupeKey: `nrd_batch:${i}:${generateId().toString()}`,
		});
		batchesEnqueued++;
	}

	return {
		skipped: false,
		domainsParsed: domains.length,
		batchesEnqueued,
	};
}
