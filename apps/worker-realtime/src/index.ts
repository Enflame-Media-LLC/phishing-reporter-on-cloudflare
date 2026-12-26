import { DurableObject } from "cloudflare:workers";
import type { CloudflareEnv } from "@phishing/shared";

/** Stub Durable Object — implemented in PSH-9. */
export class RunStreamHub extends DurableObject<CloudflareEnv> {
	override async fetch(_request: Request): Promise<Response> {
		return Response.json({ status: "stub", hub: "RunStreamHub" });
	}
}

/** Stub Durable Object — implemented in PSH-10. */
export class LiveVisitHub extends DurableObject<CloudflareEnv> {
	override async fetch(_request: Request): Promise<Response> {
		return Response.json({ status: "stub", hub: "LiveVisitHub" });
	}
}

/** Stub Durable Object — implemented in PSH-9. */
export class CoordinatorLockDO extends DurableObject<CloudflareEnv> {
	override async fetch(_request: Request): Promise<Response> {
		return Response.json({ status: "stub", hub: "CoordinatorLockDO" });
	}
}

export default {
	async fetch(): Promise<Response> {
		return new Response("Internal realtime Durable Objects Worker.", { status: 404 });
	},
} satisfies ExportedHandler<CloudflareEnv>;
