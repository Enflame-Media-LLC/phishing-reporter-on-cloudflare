import { type CoreRuntime, envInt } from "@phishing/core";
import { favicons, sweepOrphanR2Blobs } from "@phishing/db";
import type { CloudflareEnv } from "@phishing/shared";
import { lte } from "drizzle-orm";

export interface FaviconRefreshResult {
	checked: number;
	updated: number;
}

/**
 * 6-hour bounded favicon refresh: normalizes each updated favicon ONCE via `ImageProcessor`
 * and stores PNG in D1/R2 so `GET /api/favicons/:domain` makes ZERO `env.IMAGES` calls!
 */
export async function runFaviconRefreshBatch(
	runtime: CoreRuntime,
	options: { fetchImpl?: typeof fetch; now?: Date; limit?: number } = {},
): Promise<FaviconRefreshResult> {
	const now = options.now ?? new Date();
	const due = await runtime.db
		.select()
		.from(favicons)
		.where(lte(favicons.checkAt, now))
		.limit(options.limit ?? 20);

	let updated = 0;
	for (const row of due) {
		const claimed = await runtime.repos.favicons.claimDue(row.domain, now, 120_000);
		if (!claimed) continue;

		if (!options.fetchImpl) continue;
		try {
			const res = await options.fetchImpl(`https://${row.domain}/favicon.ico`);
			if (!res.ok) continue;
			const rawBytes = new Uint8Array(await res.arrayBuffer());
			const normalized = runtime.images
				? (await runtime.images.fitImage(rawBytes, { maxWidth: 64, maxHeight: 64, format: "png", maxBytes: 32_768 }))
						.bytes
				: rawBytes;
			await runtime.repos.favicons.saveFound({
				domain: row.domain,
				png: normalized,
				version: `v-${now.getTime()}`,
				nextCheckAt: new Date(now.getTime() + 7 * 86_400_000),
				now,
			});
			updated++;
		} catch {
			// Skip individual unreachable hosts cleanly.
		}
	}

	return { checked: due.length, updated };
}

export interface DailyMaintenanceResult {
	orphanSweepRan: boolean;
	orphansDeleted: number;
	expiredSamplesDeleted: number;
}

/**
 * Daily 03:00 UTC maintenance:
 * - Sweeps orphan R2 blobs while preserving all `$r2Ref` overflow hashes across all 5 tables + 24h grace.
 * - Reconciles `SAMPLES_BUCKET` retention (`SAMPLE_RETENTION_DAYS`, default 30d).
 */
export async function runDailyMaintenance(
	runtime: CoreRuntime,
	env: CloudflareEnv,
	now: Date = new Date(),
): Promise<DailyMaintenanceResult> {
	const sweep = await sweepOrphanR2Blobs({
		db: runtime.db,
		blobs: runtime.blobs,
		now,
	});

	let expiredSamplesDeleted = 0;
	if (env.SAMPLES_BUCKET) {
		const retentionDays = envInt(env as unknown as Record<string, unknown>, "SAMPLE_RETENTION_DAYS", 30);
		const cutoffMs = now.getTime() - retentionDays * 86_400_000;
		const listed = await env.SAMPLES_BUCKET.list({ prefix: "samples/", limit: 500 });
		for (const obj of listed.objects) {
			if (obj.uploaded.getTime() < cutoffMs) {
				await env.SAMPLES_BUCKET.delete(obj.key);
				expiredSamplesDeleted++;
			}
		}
	}

	return {
		orphanSweepRan: true,
		orphansDeleted: sweep.deleted,
		expiredSamplesDeleted,
	};
}
