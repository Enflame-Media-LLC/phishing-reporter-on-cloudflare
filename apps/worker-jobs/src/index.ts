import type { CloudflareEnv, QueueJobMessage } from "@phishing/shared";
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
	async scheduled(_controller: ScheduledController, _env: CloudflareEnv): Promise<void> {
		// Implemented in PSH-18.
	},
	async fetch(request: Request, env: CloudflareEnv): Promise<Response> {
		const url = new URL(request.url);
		if (url.pathname.startsWith("/internal/workflow-event/")) {
			return handleWorkflowCallbackRequest(request, env);
		}
		return new Response("Internal jobs, workflows, and cron Worker.", { status: 404 });
	},
} satisfies ExportedHandler<CloudflareEnv, QueueJobMessage>;
