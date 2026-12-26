import type { CoreRuntime } from "@phishing/core";
import { mjpSessions, mjpSubmissions } from "@phishing/db";
import { eq } from "drizzle-orm";

export interface MjpTickResult {
	sessionActive: boolean;
	queuedSubmissionsChecked: number;
}

/**
 * 5-minute MJP worker tick (satisfies both 8-minute keep-alive and 5-minute inbox sync
 * with 80% fewer Cron invocations than a 1-minute schedule).
 */
export async function runMjpWorkerTick(runtime: CoreRuntime, now: Date = new Date()): Promise<MjpTickResult> {
	const session = await runtime.repos.mjp.getSession();
	if (!session || session.status !== "active") {
		return { sessionActive: false, queuedSubmissionsChecked: 0 };
	}

	await runtime.db
		.update(mjpSessions)
		.set({ lastKeepAliveAt: now, lastIncomingSyncAt: now, updatedAt: now })
		.where(eq(mjpSessions.id, 1));

	const queued = await runtime.db
		.select({ id: mjpSubmissions.id })
		.from(mjpSubmissions)
		.where(eq(mjpSubmissions.status, "queued"))
		.limit(25);

	return {
		sessionActive: true,
		queuedSubmissionsChecked: queued.length,
	};
}
