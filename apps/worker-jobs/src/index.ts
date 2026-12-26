import type { CloudflareEnv, QueueJobMessage } from "@phishing/shared";
import { handleScheduled } from "./cron";
import { handleQueueBatch } from "./queues/consumer";
import { handleWorkflowCallbackRequest } from "./workflows/callback";

export {
	FollowUpWorkflow,
	InvestigationWorkflow,
	OriginSweepWorkflow,
	ProviderPortalWorkflow,
	WebsiteVisitWorkflow,
} from "./workflows";

export default {
	async queue(batch: MessageBatch<QueueJobMessage>, env: CloudflareEnv): Promise<void> {
		await handleQueueBatch(batch, env);
	},
	async scheduled(controller: ScheduledController, env: CloudflareEnv): Promise<void> {
		await handleScheduled(controller, env);
	},
	async fetch(request: Request, env: CloudflareEnv): Promise<Response> {
		const url = new URL(request.url);
		if (url.pathname.startsWith("/internal/workflow-event/")) {
			return handleWorkflowCallbackRequest(request, env);
		}
		return new Response("Internal jobs, workflows, and cron Worker.", { status: 404 });
	},
} satisfies ExportedHandler<CloudflareEnv, QueueJobMessage>;
