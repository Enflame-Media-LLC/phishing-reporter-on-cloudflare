import { WorkflowEntrypoint, type WorkflowEvent, type WorkflowStep } from "cloudflare:workers";
import { runWithCoreRuntime, sha256Hex } from "@phishing/core";
import { abuseArtifacts, abuseProviderRoutes, abuseProviderRuns } from "@phishing/db";
import { type BrowserBridgeClient, type CloudflareEnv, generateId, parseId } from "@phishing/shared";
import { eq } from "drizzle-orm";
import { buildJobsCoreRuntime } from "../runtime";
import {
	assertCompactStepState,
	createContainerBridgeClients,
	redactSecretPlaceholders,
	type SerializableTaskSummary,
	signWorkflowCallbackToken,
	toSerializableTaskSummary,
} from "./callback";

export interface ProviderPortalWorkflowParams {
	jobId: string;
	reportId: string | null;
	routeId: string | null;
	runId?: string | null;
}

export interface ProviderPortalDeps {
	browserBridge?: BrowserBridgeClient;
}

export async function runProviderPortalWorkflow(
	event: Pick<WorkflowEvent<ProviderPortalWorkflowParams>, "instanceId" | "timestamp" | "payload">,
	step: WorkflowStep,
	env: CloudflareEnv,
	deps: ProviderPortalDeps = {},
): Promise<{ outcome: string; runId: string | null }> {
	const { jobId, reportId, routeId, runId: existingRunId } = event.payload;
	const bridge = deps.browserBridge ?? createContainerBridgeClients(env).browserBridge;
	const eventType = "portal.completed";

	type PreflightResult =
		| { abortOutcome: string; runId: string | null }
		| { abortOutcome: null; runId: string; portalUrl: string; instructions: string; verifiedKeys: string[] };

	// Step 1: Check durable D1 run marker & verify R2 evidence SHA-256 hashes BEFORE any external submission!
	const preflight: PreflightResult = await step.do("preflight-portal-run", async (): Promise<PreflightResult> => {
		const runtime = buildJobsCoreRuntime(env);
		return runWithCoreRuntime(runtime, async () => {
			const parsedReportId = reportId ? parseId(reportId) : undefined;
			const parsedRouteId = routeId ? parseId(routeId) : undefined;
			if (parsedReportId === undefined || parsedRouteId === undefined) {
				return assertCompactStepState("preflight-portal-run", { abortOutcome: "failed", runId: null as string | null });
			}

			// Review Focus #2: If run is already in `task_started`, settle `unknown_external_state` WITHOUT replaying!
			if (existingRunId) {
				const parsedRunId = parseId(existingRunId);
				if (parsedRunId !== undefined) {
					const existingRun = await runtime.repos.abuse.getProviderRun(parsedRunId);
					if (
						existingRun?.executionStatus === "task_started" ||
						existingRun?.executionStatus === "submission_started"
					) {
						await runtime.db
							.update(abuseProviderRuns)
							.set({ executionStatus: "unknown_external_state", updatedAt: new Date() })
							.where(eq(abuseProviderRuns.id, parsedRunId));
						await runtime.repos.abuse.transitionRouteStatus({
							routeId: parsedRouteId,
							fromStatuses: ["queued", "running"],
							toStatus: "unknown_external_state",
						});
						return assertCompactStepState("preflight-portal-run", {
							abortOutcome: "unknown_external_state",
							runId: existingRunId,
						});
					}
				}
			}

			const [route] = await runtime.db
				.select()
				.from(abuseProviderRoutes)
				.where(eq(abuseProviderRoutes.id, parsedRouteId))
				.limit(1);
			if (!route) {
				return assertCompactStepState("preflight-portal-run", { abortOutcome: "failed", runId: null as string | null });
			}

			// Re-verify immutable R2 artifact SHA-256 digests before sending evidence keys to container
			const artRows = await runtime.db
				.select()
				.from(abuseArtifacts)
				.where(eq(abuseArtifacts.reportId, parsedReportId))
				.limit(15);
			const verifiedKeys: string[] = [];
			for (const art of artRows) {
				const bytes = await runtime.blobs.getBlob(art.sha256, { verify: true });
				if (bytes) {
					verifiedKeys.push(`blobs/${art.sha256.slice(0, 2)}/${art.sha256.slice(2, 4)}/${art.sha256}`);
				}
			}

			const snapshot = (route.resolutionSnapshot ?? {}) as { portalUrl?: string; instructions?: string };
			const portalUrl = snapshot.portalUrl ?? "https://abuse.cloudflare.com";
			const payloadHash = await sha256Hex(`${parsedRouteId.toString()}:${portalUrl}:${verifiedKeys.join(",")}`);

			// Write durable `task_started` D1 marker BEFORE calling container bridge!
			const run = await runtime.repos.abuse.createProviderRun({
				reportId: parsedReportId,
				routeId: parsedRouteId,
				providerPayload: { portalUrl, evidenceKeys: verifiedKeys },
				payloadHash,
				correlationKey: `portal-${generateId().toString()}`,
				executionStatus: "task_started",
			});

			return assertCompactStepState("preflight-portal-run", {
				abortOutcome: null as string | null,
				runId: run.id.toString(),
				portalUrl,
				instructions: redactSecretPlaceholders(snapshot.instructions ?? "Submit abuse evidence"),
				verifiedKeys,
			});
		});
	});

	if (preflight.abortOutcome !== null) {
		return { outcome: preflight.abortOutcome, runId: preflight.runId };
	}

	const activePreflight = preflight;

	// Step 2: Start async container portal task (202 Accepted)
	const started = await step.do("start-portal-task", async () => {
		const token = await signWorkflowCallbackToken(env.INTERNAL_CALLBACK_SECRET ?? "dev-secret", {
			workflowName: "PROVIDER_PORTAL_WORKFLOW",
			instanceId: event.instanceId,
			eventType,
		});
		const res = await bridge.startTask({
			taskId: `portal-${jobId}`,
			kind: "portal_task",
			targetUrl: activePreflight.portalUrl,
			egress: "reporting",
			routeId: routeId ?? undefined,
			evidenceR2Keys: activePreflight.verifiedKeys,
			instructions: activePreflight.instructions,
			callback: {
				workflowName: "PROVIDER_PORTAL_WORKFLOW",
				instanceId: event.instanceId,
				eventType,
				token,
			},
		});
		return assertCompactStepState("start-portal-task", res);
	});

	// Step 3: Suspend via waitForEvent + fallback poll
	let result: SerializableTaskSummary;
	try {
		const ev = await step.waitForEvent<SerializableTaskSummary>("await-portal-task", {
			type: eventType,
			timeout: "30 minutes",
		});
		result = assertCompactStepState("await-portal-task", toSerializableTaskSummary(ev.payload));
	} catch {
		result = await step.do("poll-portal-task", async () => {
			const polled = await bridge.getTaskStatus(started.taskId);
			return assertCompactStepState("poll-portal-task", toSerializableTaskSummary(polled));
		});
	}

	// Step 4: Settle run & route status in D1
	const outcome = await step.do("settle-portal-run", async () => {
		const runtime = buildJobsCoreRuntime(env);
		return runWithCoreRuntime(runtime, async () => {
			const parsedRunId = parseId(preflight.runId!)!;
			const parsedRouteId = parseId(routeId!)!;
			const nextRunStatus =
				result.status === "completed"
					? "completed"
					: result.status === "unknown_external_state"
						? "unknown_external_state"
						: "failed";
			const nextRouteStatus =
				result.status === "completed"
					? "submitted"
					: result.status === "unknown_external_state"
						? "unknown_external_state"
						: "needs_human";

			await runtime.db
				.update(abuseProviderRuns)
				.set({ executionStatus: nextRunStatus, updatedAt: new Date() })
				.where(eq(abuseProviderRuns.id, parsedRunId));
			await runtime.repos.abuse.transitionRouteStatus({
				routeId: parsedRouteId,
				fromStatuses: ["queued", "running"],
				toStatus: nextRouteStatus,
			});
			return assertCompactStepState("settle-portal-run", nextRouteStatus);
		});
	});

	return { outcome, runId: preflight.runId };
}

export class ProviderPortalWorkflow extends WorkflowEntrypoint<CloudflareEnv, ProviderPortalWorkflowParams> {
	override async run(event: WorkflowEvent<ProviderPortalWorkflowParams>, step: WorkflowStep): Promise<void> {
		await runProviderPortalWorkflow(event, step, this.env);
	}
}
