import { DurableObject } from "cloudflare:workers";
import type { CloudflareEnv } from "@phishing/shared";

export { CoordinatorLockDO, createDoDistributedLock } from "./coordinator_lock";
export { RunStreamHub } from "./run_stream_hub";
export { isMilestoneEvent, isTerminalEvent, projectSseEvent, withoutBackendSecrets } from "./sse_projection";

/** Stub LiveVisitHub — replaced by WebSocket Hibernation implementation in PSH-10. */
export class LiveVisitHub extends DurableObject<CloudflareEnv> {
	async fetch(): Promise<Response> {
		return Response.json({ ok: true, stub: "LiveVisitHub" });
	}
}

export default {
	async fetch(): Promise<Response> {
		return Response.json({ ok: true, service: "psh-worker-realtime" });
	},
} satisfies ExportedHandler<CloudflareEnv>;
