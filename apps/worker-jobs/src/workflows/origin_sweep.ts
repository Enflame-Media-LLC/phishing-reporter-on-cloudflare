import { WorkflowEntrypoint, type WorkflowEvent, type WorkflowStep } from "cloudflare:workers";
import { runWithCoreRuntime } from "@phishing/core";
import { enqueueJob } from "@phishing/core/queues";
import { type CloudflareEnv, type OriginProbeClient, type OriginProbeSliceResult, parseId } from "@phishing/shared";
import { buildJobsCoreRuntime } from "../runtime";
import { assertCompactStepState, createContainerBridgeClients, signWorkflowCallbackToken } from "./callback";

export interface OriginSweepWorkflowParams {
	jobId: string;
	reportId: string | null;
	domain?: string;
	cidr?: string;
	expectedKitHashes?: string[];
}

export interface OriginSweepDeps {
	originProbe?: OriginProbeClient;
}

export async function runOriginSweepWorkflow(
	event: Pick<WorkflowEvent<OriginSweepWorkflowParams>, "instanceId" | "timestamp" | "payload">,
	step: WorkflowStep,
	env: CloudflareEnv,
	deps: OriginSweepDeps = {},
): Promise<{ matchedIps: string[] }> {
	const { jobId, reportId, domain, cidr, expectedKitHashes } = event.payload;
	if (!domain || !cidr || !expectedKitHashes || expectedKitHashes.length === 0) {
		return { matchedIps: [] };
	}

	const originProbe = deps.originProbe ?? createContainerBridgeClients(env).originProbe;
	const eventType = "origin_slice.completed";

	// Respect VirusTotal passive DNS 4 req/min rate limit with zero Worker CPU via step.sleep!
	await step.sleep("vt-rate-limit-pace", "16 seconds");

	const started = await step.do("start-origin-slice", async () => {
		const token = await signWorkflowCallbackToken(env.INTERNAL_CALLBACK_SECRET ?? "dev-secret", {
			workflowName: "ORIGIN_SWEEP_WORKFLOW",
			instanceId: event.instanceId,
			eventType,
		});
		const res = await originProbe.startSlice({
			taskId: `origin-${jobId}`,
			domain,
			cidr,
			expectedKitHashes,
			callback: {
				workflowName: "ORIGIN_SWEEP_WORKFLOW",
				instanceId: event.instanceId,
				eventType,
				token,
			},
		});
		return assertCompactStepState("start-origin-slice", res);
	});

	let sliceResult: OriginProbeSliceResult;
	try {
		const ev = await step.waitForEvent<OriginProbeSliceResult>("await-origin-slice", {
			type: eventType,
			timeout: "20 minutes",
		});
		sliceResult = assertCompactStepState("await-origin-slice", ev.payload);
	} catch {
		sliceResult = await step.do("poll-origin-slice", async () => {
			const polled = await originProbe.getSliceStatus(started.taskId);
			return assertCompactStepState("poll-origin-slice", polled);
		});
	}

	const matchedIps = sliceResult.matches.map((m) => m.ip);
	if (matchedIps.length > 0 && reportId) {
		await step.do("record-origin-matches", async () => {
			const runtime = buildJobsCoreRuntime(env);
			return runWithCoreRuntime(runtime, async () => {
				const parsedReportId = parseId(reportId);
				if (parsedReportId !== undefined) {
					await runtime.repos.abuse.appendEvent({
						reportId: parsedReportId,
						eventType: "origin.matched",
						data: { domain, cidr, matchedIps },
					});
					await enqueueJob(env, runtime.repos.abuse, {
						jobType: "resolve_report",
						reportId: parsedReportId,
						payload: { originIps: matchedIps, domain },
						dedupeKey: `resolve_report:origin:${parsedReportId.toString()}:${matchedIps[0]}`,
					});
				}
				return assertCompactStepState("record-origin-matches", { count: matchedIps.length });
			});
		});
	}

	return { matchedIps };
}

export class OriginSweepWorkflow extends WorkflowEntrypoint<CloudflareEnv, OriginSweepWorkflowParams> {
	override async run(event: WorkflowEvent<OriginSweepWorkflowParams>, step: WorkflowStep): Promise<void> {
		await runOriginSweepWorkflow(event, step, this.env);
	}
}
