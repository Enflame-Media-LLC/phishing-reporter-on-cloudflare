import { WorkflowEntrypoint, type WorkflowEvent, type WorkflowStep } from "cloudflare:workers";
import { runWithCoreRuntime } from "@phishing/core";
import { enqueueJob } from "@phishing/core/queues";
import { type BrowserBridgeClient, type CloudflareEnv, parseId } from "@phishing/shared";
import { buildJobsCoreRuntime } from "../runtime";
import {
	assertCompactStepState,
	createContainerBridgeClients,
	type SerializableTaskSummary,
	signWorkflowCallbackToken,
	toSerializableTaskSummary,
} from "./callback";

export interface WebsiteVisitWorkflowParams {
	jobId: string;
	submissionId: string | null;
	reporterKey?: string;
}

export interface WebsiteVisitDeps {
	browserBridge?: BrowserBridgeClient;
}

export async function runWebsiteVisitWorkflow(
	event: Pick<WorkflowEvent<WebsiteVisitWorkflowParams>, "instanceId" | "timestamp" | "payload">,
	step: WorkflowStep,
	env: CloudflareEnv,
	deps: WebsiteVisitDeps = {},
): Promise<{ status: string; submissionId: string | null }> {
	const { jobId, submissionId, reporterKey = "anonymous" } = event.payload;
	const bridge = deps.browserBridge ?? createContainerBridgeClients(env).browserBridge;
	const eventType = "visit.completed";

	const publishStream = async (kind: string, detail: Record<string, unknown>) => {
		if (!submissionId || !env.RUN_STREAM_HUB) return;
		const stub = env.RUN_STREAM_HUB.get(env.RUN_STREAM_HUB.idFromName(submissionId));
		await stub
			.fetch("https://run-stream-hub/publish", {
				method: "POST",
				headers: { "content-type": "application/json" },
				body: JSON.stringify({ kind, ...detail }),
			})
			.catch(() => {});
	};

	try {
		const target = await step.do("load-submission", async () => {
			const runtime = buildJobsCoreRuntime(env);
			return runWithCoreRuntime(runtime, async () => {
				const parsedSubId = submissionId ? parseId(submissionId) : undefined;
				if (parsedSubId === undefined) return { url: null as string | null };
				const sub = await runtime.repos.submissions.get(parsedSubId);
				const url = sub && sub.data.kind === "website" ? sub.data.website.url : null;
				if (sub) {
					await runtime.repos.submissions.update(parsedSubId, { status: "running" });
				}
				await publishStream("status", { stage: "starting_visit", url });
				return assertCompactStepState("load-submission", { url });
			});
		});

		if (!target.url || !submissionId) {
			return { status: "skipped", submissionId };
		}

		// Step 1: Start async container task (returns 202 + { taskId } in <100ms, zero held HTTP!)
		const started = await step.do("start-visit", async () => {
			const token = await signWorkflowCallbackToken(env.INTERNAL_CALLBACK_SECRET ?? "dev-secret", {
				workflowName: "WEBSITE_VISIT_WORKFLOW",
				instanceId: event.instanceId,
				eventType,
			});
			const res = await bridge.startTask({
				taskId: `visit-${jobId}`,
				kind: "visit",
				targetUrl: target.url!,
				egress: "phishing",
				submissionId,
				liveStreamEnabled: true,
				callback: {
					workflowName: "WEBSITE_VISIT_WORKFLOW",
					instanceId: event.instanceId,
					eventType,
					token,
				},
			});
			await publishStream("status", { stage: "browser_running", taskId: res.taskId });
			return assertCompactStepState("start-visit", res);
		});

		// Step 2: Suspend with zero CPU / zero held socket via waitForEvent, with fallback poll on timeout!
		let taskResult: SerializableTaskSummary;
		try {
			const ev = await step.waitForEvent<SerializableTaskSummary>("await-visit", {
				type: eventType,
				timeout: "20 minutes",
			});
			taskResult = assertCompactStepState("await-visit", toSerializableTaskSummary(ev.payload));
		} catch {
			taskResult = await step.do("poll-visit", async () => {
				const polled = await bridge.getTaskStatus(started.taskId);
				return assertCompactStepState("poll-visit", toSerializableTaskSummary(polled));
			});
		}

		// Step 3: Persist verdict & enqueue resolve_report onto PRIORITY_QUEUE
		await step.do("finalize-visit", async () => {
			const runtime = buildJobsCoreRuntime(env);
			return runWithCoreRuntime(runtime, async () => {
				const parsedSubId = parseId(submissionId)!;
				const existing = await runtime.repos.submissions.get(parsedSubId);
				const nextStatus = taskResult.status === "completed" ? "reported" : "failed";
				if (existing && existing.data.kind === "website") {
					let visitSummary: Record<string, unknown> = {};
					try {
						visitSummary = JSON.parse(taskResult.summaryJsonStr) as Record<string, unknown>;
					} catch {
						visitSummary = {};
					}
					await runtime.repos.submissions.update(parsedSubId, {
						status: nextStatus,
						info: taskResult.error ?? null,
						data: {
							kind: "website",
							website: {
								...existing.data.website,
								visitSummary,
								artifactKeys: taskResult.artifactKeys,
							},
						},
					});
				}
				if (taskResult.status === "completed") {
					await enqueueJob(env, runtime.repos.abuse, {
						jobType: "resolve_report",
						submissionId: parsedSubId,
						payload: { submissionId, artifactKeys: taskResult.artifactKeys ?? [] },
						dedupeKey: `resolve_report:visit:${submissionId}`,
					});
				}
				await publishStream("done", { status: nextStatus });
				return assertCompactStepState("finalize-visit", { nextStatus });
			});
		});

		return { status: taskResult.status, submissionId };
	} finally {
		// Guaranteed cleanup of LiveVisitHub & CoordinatorLockDO fair-share visit slot even on error!
		await step.do("cleanup-visit-resources", async () => {
			if (submissionId && env.LIVE_VISIT_HUB) {
				const liveStub = env.LIVE_VISIT_HUB.get(env.LIVE_VISIT_HUB.idFromName(submissionId));
				await liveStub.fetch("https://live-visit-hub/end", { method: "POST" }).catch(() => {});
			}
			if (env.COORDINATOR_LOCK_DO) {
				const lockStub = env.COORDINATOR_LOCK_DO.get(env.COORDINATOR_LOCK_DO.idFromName("pool:global"));
				await lockStub
					.fetch("https://coordinator-lock/slots/release", {
						method: "POST",
						headers: { "content-type": "application/json" },
						body: JSON.stringify({ pool: "visit", slotId: jobId, ownerKey: reporterKey }),
					})
					.catch(() => {});
			}
			return { cleaned: true };
		});
	}
}

export class WebsiteVisitWorkflow extends WorkflowEntrypoint<CloudflareEnv, WebsiteVisitWorkflowParams> {
	override async run(event: WorkflowEvent<WebsiteVisitWorkflowParams>, step: WorkflowStep): Promise<void> {
		await runWebsiteVisitWorkflow(event, step, this.env);
	}
}
