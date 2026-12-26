import type { CloudflareEnv } from "@phishing/shared";

export { CoordinatorLockDO, createDoDistributedLock } from "./coordinator_lock";
export { LiveVisitHub } from "./live_visit_hub";
export { RunStreamHub } from "./run_stream_hub";
export { isMilestoneEvent, isTerminalEvent, projectSseEvent, withoutBackendSecrets } from "./sse_projection";

export default {
	async fetch(): Promise<Response> {
		return Response.json({ ok: true, service: "psh-worker-realtime" });
	},
} satisfies ExportedHandler<CloudflareEnv>;
