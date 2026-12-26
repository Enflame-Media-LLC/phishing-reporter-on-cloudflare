import { DurableObject } from "cloudflare:workers";
import { createBridgeRequestHandler } from "./server";

export interface BridgeWorkerEnv {
	BRIDGE_CONTAINER: DurableObjectNamespace;
	ARTIFACTS_BUCKET: R2Bucket;
	SAMPLES_BUCKET: R2Bucket;
	ENVIRONMENT?: string;
	BROWSER_BACKEND?: string;
	SLEEP_AFTER?: string;
	INTERNAL_CALLBACK_SECRET?: string;
	WORKER_JOBS_CALLBACK_URL?: string;
	CENSYS_PROXY_URL?: string;
	BROWSER_FABRIC_ENDPOINT?: string;
	BROWSER_FABRIC_API_KEY?: string;
	CF_BROWSER_RENDERING_ACCOUNT_ID?: string;
	CF_BROWSER_RENDERING_API_TOKEN?: string;
}

/**
 * Scale-to-zero Cloudflare Containers Durable Object wrapper (`sleepAfter = "10m"`).
 * Only reachable via internal Durable Object / service bindings from `apps/worker-jobs`.
 */
export class BridgeContainer extends DurableObject<BridgeWorkerEnv> {
	static readonly defaultPort = 8080;
	static readonly sleepAfter = "10m";
	readonly defaultPort = 8080;
	readonly sleepAfter = "10m";

	private readonly handler: (request: Request) => Promise<Response>;

	constructor(ctx: DurableObjectState, env: BridgeWorkerEnv) {
		super(ctx, env);
		this.handler = createBridgeRequestHandler({
			bridgeSecret: env.INTERNAL_CALLBACK_SECRET?.trim() ?? "",
			callbackBaseUrl: env.WORKER_JOBS_CALLBACK_URL?.trim() ?? "https://psh-worker-jobs.internal",
			browserBackendName: env.BROWSER_BACKEND?.trim() ?? "fabric",
			socksDeps: {
				proxyUrl: env.CENSYS_PROXY_URL,
			},
		});
	}

	override async fetch(request: Request): Promise<Response> {
		return this.handler(request);
	}
}

export default {
	async fetch(): Promise<Response> {
		return Response.json(
			{ error: "Forbidden: psh-container-bridge is internal-only via BRIDGE_CONTAINER binding." },
			{ status: 403 },
		);
	},
} satisfies ExportedHandler<BridgeWorkerEnv>;
