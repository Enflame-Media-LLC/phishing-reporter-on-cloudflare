import { WorkflowEntrypoint, type WorkflowEvent, type WorkflowStep } from "cloudflare:workers";
import type { CloudflareEnv, QueueJobMessage } from "@phishing/shared";
import { handleQueueBatch } from "./queues/consumer";

/** Stub Workflows — implemented in PSH-17. */
export class WebsiteVisitWorkflow extends WorkflowEntrypoint<CloudflareEnv, Record<string, unknown>> {
	override async run(_event: WorkflowEvent<Record<string, unknown>>, _step: WorkflowStep): Promise<void> {}
}

export class ProviderPortalWorkflow extends WorkflowEntrypoint<CloudflareEnv, Record<string, unknown>> {
	override async run(_event: WorkflowEvent<Record<string, unknown>>, _step: WorkflowStep): Promise<void> {}
}

export class FollowUpWorkflow extends WorkflowEntrypoint<CloudflareEnv, Record<string, unknown>> {
	override async run(_event: WorkflowEvent<Record<string, unknown>>, _step: WorkflowStep): Promise<void> {}
}

export class InvestigationWorkflow extends WorkflowEntrypoint<CloudflareEnv, Record<string, unknown>> {
	override async run(_event: WorkflowEvent<Record<string, unknown>>, _step: WorkflowStep): Promise<void> {}
}

export class OriginSweepWorkflow extends WorkflowEntrypoint<CloudflareEnv, Record<string, unknown>> {
	override async run(_event: WorkflowEvent<Record<string, unknown>>, _step: WorkflowStep): Promise<void> {}
}

export default {
	async queue(batch: MessageBatch<QueueJobMessage>, env: CloudflareEnv): Promise<void> {
		await handleQueueBatch(batch, env);
	},
	async scheduled(_controller: ScheduledController, _env: CloudflareEnv): Promise<void> {
		// Implemented in PSH-18.
	},
	async fetch(): Promise<Response> {
		return new Response("Internal jobs, workflows, and cron Worker.", { status: 404 });
	},
} satisfies ExportedHandler<CloudflareEnv, QueueJobMessage>;
