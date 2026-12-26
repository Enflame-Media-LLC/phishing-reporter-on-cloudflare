import { type CoreRuntime, envBool } from "@phishing/core";
import { campaigns, jobs } from "@phishing/db";
import type { CloudflareEnv } from "@phishing/shared";
import { eq, sql } from "drizzle-orm";

const DEFAULT_CT_LOG_URL = "https://ct.googleapis.com/logs/us1/argon2026h2";

export interface CtTickResult {
	skipped: boolean;
	reason?: string;
	logsChecked: number;
}

export async function countActiveWatches(runtime: CoreRuntime): Promise<number> {
	const [campRow] = await runtime.db.select({ count: sql<number>`count(*)` }).from(campaigns);
	const [watchRow] = await runtime.db
		.select({ count: sql<number>`count(*)` })
		.from(jobs)
		.where(eq(jobs.jobType, "watch_redirector"));
	return Number(campRow?.count ?? 0) + Number(watchRow?.count ?? 0);
}

/**
 * Bounded CT log tailer tick:
 * - Short-circuits with ZERO outbound fetches when `CT_TAILER_ENABLED === "false"` OR active watches == 0.
 * - Persists cursors strictly in strongly consistent D1 `ct_log_cursors` (ZERO KV writes!).
 */
export async function runCtTailerTick(
	runtime: CoreRuntime,
	env: CloudflareEnv,
	options: { fetchImpl?: typeof fetch; logUrl?: string } = {},
): Promise<CtTickResult> {
	if (!envBool(env as unknown as Record<string, unknown>, "CT_TAILER_ENABLED", true)) {
		return { skipped: true, reason: "disabled", logsChecked: 0 };
	}

	const activeWatches = await countActiveWatches(runtime);
	if (activeWatches === 0) {
		return { skipped: true, reason: "no_active_watches", logsChecked: 0 };
	}

	const logUrl = options.logUrl ?? DEFAULT_CT_LOG_URL;
	const fetchImpl = options.fetchImpl ?? fetch;
	const existingCursor = await runtime.repos.ops.getCtCursor(logUrl);

	const sthRes = await fetchImpl(`${logUrl}/ct/v1/get-sth`);
	if (!sthRes.ok) {
		return { skipped: false, reason: `sth_http_${sthRes.status}`, logsChecked: 0 };
	}
	const sth = (await sthRes.json()) as { tree_size?: number; timestamp?: number };
	const treeSize = typeof sth.tree_size === "number" ? sth.tree_size : (existingCursor?.treeSize ?? 0);
	const lastEntryIndex = existingCursor?.lastEntryIndex ?? Math.max(0, treeSize - 1);

	await runtime.repos.ops.upsertCtCursor({
		logUrl,
		treeSize,
		lastEntryIndex: Math.min(treeSize, lastEntryIndex + 256),
		sthTimestamp: typeof sth.timestamp === "number" ? new Date(sth.timestamp) : new Date(),
	});

	return { skipped: false, logsChecked: 1 };
}
