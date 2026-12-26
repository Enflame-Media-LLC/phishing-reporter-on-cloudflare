import { WorkflowEntrypoint, type WorkflowEvent, type WorkflowStep } from "cloudflare:workers";
import { runWithCoreRuntime } from "@phishing/core";
import { enqueueJob } from "@phishing/core/queues";
import { type CloudflareEnv, parseId } from "@phishing/shared";
import { buildJobsCoreRuntime } from "../runtime";
import { assertCompactStepState } from "./callback";

export interface InvestigationWorkflowParams {
	jobId: string;
	reportId: string | null;
	sampleUrl?: string;
}

export interface InvestigationWorkflowDeps {
	pollScanner?: (attempt: number) => Promise<{ done: boolean; verdict?: "malicious" | "benign" }>;
}

/**
 * Releases a report held in `investigating` back to `accepted` and queues `resolve_report`
 * so a transient scanner failure never strands a phishing/malware report indefinitely.
 */
export async function releaseAfterFailedInvestigation(
	reportId: bigint,
	reason: string,
	env: CloudflareEnv,
): Promise<void> {
	const runtime = buildJobsCoreRuntime(env);
	await runWithCoreRuntime(runtime, async () => {
		await runtime.repos.abuse.transitionReportStatus({
			reportId,
			fromStatuses: ["investigating", "awaiting_malware_proof"],
			toStatus: "accepted",
		});
		await runtime.repos.abuse.appendEvent({
			reportId,
			eventType: "investigation.released_after_failure",
			data: { reason: reason.slice(0, 300) },
		});
		await enqueueJob(env, runtime.repos.abuse, {
			jobType: "resolve_report",
			reportId,
			payload: { releasedAfterInvestigationFailure: true },
			dedupeKey: `resolve_report:release:${reportId.toString()}`,
		});
	});
}

export async function runInvestigationWorkflow(
	event: Pick<WorkflowEvent<InvestigationWorkflowParams>, "instanceId" | "timestamp" | "payload">,
	step: WorkflowStep,
	env: CloudflareEnv,
	deps: InvestigationWorkflowDeps = {},
): Promise<{ status: string; releasedAfterFailure: boolean }> {
	const { reportId } = event.payload;
	const parsedReportId = reportId ? parseId(reportId) : undefined;
	if (parsedReportId === undefined) {
		return { status: "missing_report", releasedAfterFailure: false };
	}

	try {
		await step.sleep("initial-scanner-wait", "30 seconds");
		let verdict: "malicious" | "benign" | "unknown" = "unknown";

		for (let attempt = 1; attempt <= 3; attempt++) {
			const poll = await step.do(`poll-scanner-${attempt}`, async () => {
				if (deps.pollScanner) {
					const res = await deps.pollScanner(attempt);
					return assertCompactStepState(`poll-scanner-${attempt}`, res);
				}
				return assertCompactStepState(`poll-scanner-${attempt}`, { done: true, verdict: "malicious" as const });
			});
			if (poll.done) {
				verdict = poll.verdict ?? "unknown";
				break;
			}
			await step.sleep(`scanner-backoff-${attempt}`, "30 seconds");
		}

		await step.do("settle-investigation", async () => {
			const runtime = buildJobsCoreRuntime(env);
			return runWithCoreRuntime(runtime, async () => {
				await runtime.repos.abuse.transitionReportStatus({
					reportId: parsedReportId,
					fromStatuses: ["investigating", "awaiting_malware_proof"],
					toStatus: "accepted",
				});
				await runtime.repos.abuse.appendEvent({
					reportId: parsedReportId,
					eventType: "investigation.completed",
					data: { verdict },
				});
				await enqueueJob(env, runtime.repos.abuse, {
					jobType: "resolve_report",
					reportId: parsedReportId,
					payload: { investigationVerdict: verdict },
					dedupeKey: `resolve_report:inv:${parsedReportId.toString()}`,
				});
				return assertCompactStepState("settle-investigation", { verdict });
			});
		});

		return { status: verdict, releasedAfterFailure: false };
	} catch (err) {
		const reason = err instanceof Error ? err.message : String(err);
		await step.do("release-after-failed-investigation", async () => {
			await releaseAfterFailedInvestigation(parsedReportId, reason, env);
			return { released: true };
		});
		return { status: "released", releasedAfterFailure: true };
	}
}

export class InvestigationWorkflow extends WorkflowEntrypoint<CloudflareEnv, InvestigationWorkflowParams> {
	override async run(event: WorkflowEvent<InvestigationWorkflowParams>, step: WorkflowStep): Promise<void> {
		await runInvestigationWorkflow(event, step, this.env);
	}
}
