import { runWithCoreRuntime } from "@phishing/core";
import type { CloudflareEnv } from "@phishing/shared";
import { buildJobsCoreRuntime } from "../runtime";
import { type CtTickResult, runCtTailerTick } from "./ct_tick";
import {
	type DailyMaintenanceResult,
	type FaviconRefreshResult,
	runDailyMaintenance,
	runFaviconRefreshBatch,
} from "./maintenance";
import { type MjpTickResult, runMjpWorkerTick } from "./mjp_tick";
import { MAX_NRD_BATCH_DOMAINS, type NrdFanoutResult, runNrdFanoutTick } from "./nrd_fanout";
import { runPeriodicSchedulers, type SchedulerTickResult } from "./schedulers";

export { MAX_NRD_BATCH_DOMAINS };

/** Strictly 3 Cloudflare Cron schedules — ZERO 1-minute `* * * * *` Cron! */
export const SUPPORTED_CRONS = ["*/5 * * * *", "0 */6 * * *", "0 3 * * *"] as const;

export interface ScheduledTickSummary {
	cron: string;
	schedulers?: SchedulerTickResult;
	mjp?: MjpTickResult;
	ct?: CtTickResult;
	favicons?: FaviconRefreshResult;
	nrd?: NrdFanoutResult;
	maintenance?: DailyMaintenanceResult;
}

export interface ScheduledDeps {
	fetchImpl?: typeof fetch;
}

export async function handleScheduled(
	controller: Pick<ScheduledController, "cron" | "scheduledTime">,
	env: CloudflareEnv,
	deps: ScheduledDeps = {},
): Promise<ScheduledTickSummary> {
	const runtime = buildJobsCoreRuntime(env);
	const now = new Date(controller.scheduledTime || Date.now());

	return runWithCoreRuntime(runtime, async () => {
		const summary: ScheduledTickSummary = { cron: controller.cron };

		if (controller.cron === "*/5 * * * *") {
			summary.schedulers = await runPeriodicSchedulers(runtime, env, now);
			summary.mjp = await runMjpWorkerTick(runtime, now);
			summary.ct = await runCtTailerTick(runtime, env, { fetchImpl: deps.fetchImpl });
			return summary;
		}

		if (controller.cron === "0 */6 * * *") {
			summary.favicons = await runFaviconRefreshBatch(runtime, { fetchImpl: deps.fetchImpl, now });
			summary.nrd = await runNrdFanoutTick(runtime, env, { fetchImpl: deps.fetchImpl });
			return summary;
		}

		if (controller.cron === "0 3 * * *") {
			summary.maintenance = await runDailyMaintenance(runtime, env, now);
			return summary;
		}

		return summary;
	});
}
