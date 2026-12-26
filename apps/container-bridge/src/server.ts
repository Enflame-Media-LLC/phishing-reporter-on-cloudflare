import { constantTimeEqual } from "@phishing/core";
import type { BrowserBridgeStartRequest, BrowserBridgeTaskStatus } from "@phishing/shared";
import { dispatchBrowserTask, dispatchOriginProbeSlice, TaskRegistry } from "./browser_handler";
import type { BrowserBackend, BrowserBackendExecutionContext } from "./cf_browser_rendering";
import { type OriginProbeDeps, validatePublicSweepTargets } from "./origin_probe_handler";
import { handleSocksFetch, type SocksHandlerDeps } from "./socks_handler";

export interface BridgeServerDeps {
	bridgeSecret: string;
	callbackBaseUrl: string;
	fetchImpl?: typeof fetch;
	browserBackend?: BrowserBackend;
	browserBackendName?: string;
	runBrowserTask?: (
		request: BrowserBridgeStartRequest,
		context: BrowserBackendExecutionContext,
	) => Promise<BrowserBridgeTaskStatus>;
	originProbeDeps?: OriginProbeDeps;
	socksDeps?: SocksHandlerDeps;
	onTempFileCreated?: (path: string) => void;
	registry?: TaskRegistry;
}

function isAuthorizedRequest(request: Request, expectedSecret: string): boolean {
	if (!expectedSecret) return false;
	const supplied = request.headers.get("x-bridge-secret")?.trim() ?? "";
	if (!supplied) return false;
	return constantTimeEqual(expectedSecret, supplied);
}

/**
 * Builds the internal authenticated HTTP handler for the scale-to-zero Cloudflare Container bridge.
 * Exposed endpoints (all require `x-bridge-secret` except `/healthz`):
 * - `POST /browser/visit` & `POST /browser/task` -> `202 { taskId, accepted: true }`
 * - `POST /probe/origin-tls-slice` -> `202 { taskId, accepted: true }`
 * - `POST /probe/socks-fetch` -> `200 { status, bodyText }`
 * - `GET /tasks/:taskId` -> `200 BrowserBridgeTaskStatus | OriginProbeSliceResult`
 * - `DELETE /tasks/:taskId` -> `204`
 */
export function createBridgeRequestHandler(deps: BridgeServerDeps): (request: Request) => Promise<Response> {
	const registry = deps.registry ?? new TaskRegistry();

	return async (request: Request): Promise<Response> => {
		const url = new URL(request.url);

		if (request.method === "GET" && url.pathname === "/healthz") {
			return Response.json({ ok: true, backend: deps.browserBackend?.name ?? deps.browserBackendName ?? "fabric" });
		}

		if (!isAuthorizedRequest(request, deps.bridgeSecret)) {
			return Response.json({ error: "Unauthorized container bridge request." }, { status: 401 });
		}

		if (request.method === "POST" && (url.pathname === "/browser/visit" || url.pathname === "/browser/task")) {
			try {
				const body = await request.json();
				const accepted = dispatchBrowserTask(body, {
					registry,
					callbackBaseUrl: deps.callbackBaseUrl,
					fetchImpl: deps.fetchImpl,
					browserBackend: deps.browserBackend,
					browserBackendName: deps.browserBackendName,
					runBrowserTask: deps.runBrowserTask,
					onTempFileCreated: deps.onTempFileCreated,
				});
				return Response.json(accepted, { status: 202 });
			} catch (error) {
				return Response.json(
					{ error: error instanceof Error ? error.message : "Invalid browser task request." },
					{ status: 400 },
				);
			}
		}

		if (request.method === "POST" && url.pathname === "/probe/origin-tls-slice") {
			try {
				const body = (await request.json()) as { cidr?: string };
				if (typeof body?.cidr === "string") {
					validatePublicSweepTargets(body.cidr);
				}
				const accepted = dispatchOriginProbeSlice(body, {
					registry,
					callbackBaseUrl: deps.callbackBaseUrl,
					fetchImpl: deps.fetchImpl,
					originProbeDeps: deps.originProbeDeps,
				});
				return Response.json(accepted, { status: 202 });
			} catch (error) {
				return Response.json(
					{ error: error instanceof Error ? error.message : "Invalid origin probe slice request." },
					{ status: 400 },
				);
			}
		}

		if (request.method === "POST" && url.pathname === "/probe/socks-fetch") {
			try {
				const body = await request.json();
				const result = await handleSocksFetch(body as Parameters<typeof handleSocksFetch>[0], {
					fetchImpl: deps.fetchImpl,
					...deps.socksDeps,
				});
				return Response.json(result, { status: 200 });
			} catch (error) {
				return Response.json(
					{ error: error instanceof Error ? error.message : "Invalid SOCKS fetch request." },
					{ status: 400 },
				);
			}
		}

		const taskMatch = url.pathname.match(/^\/tasks\/([^/]+)$/);
		if (taskMatch) {
			const taskId = decodeURIComponent(taskMatch[1]!);
			if (request.method === "GET") {
				const record = registry.get(taskId);
				if (!record) {
					return Response.json({ error: "Task not found." }, { status: 404 });
				}
				return Response.json(record, { status: 200 });
			}
			if (request.method === "DELETE") {
				registry.cancel(taskId);
				return new Response(null, { status: 204 });
			}
		}

		return Response.json({ error: "Not found." }, { status: 404 });
	};
}

// Standalone container HTTP entrypoint (executed by Dockerfile CMD inside Cloudflare Containers).
if (typeof process !== "undefined" && process.env.BRIDGE_AUTOSTART === "1") {
	const port = Number(process.env.PORT ?? "8080");
	const handler = createBridgeRequestHandler({
		bridgeSecret: process.env.INTERNAL_CALLBACK_SECRET ?? "",
		callbackBaseUrl: process.env.WORKER_JOBS_CALLBACK_URL ?? "https://psh-worker-jobs.internal",
		browserBackendName: process.env.BROWSER_BACKEND ?? "fabric",
		socksDeps: {
			proxyUrl: process.env.CENSYS_PROXY_URL,
		},
	});

	const { createServer } = await import("node:http");
	const server = createServer(async (req, res) => {
		const chunks: Uint8Array[] = [];
		for await (const chunk of req) {
			chunks.push(typeof chunk === "string" ? Buffer.from(chunk) : chunk);
		}
		const body = chunks.length > 0 ? Buffer.concat(chunks) : undefined;
		const headers = new Headers();
		for (const [k, v] of Object.entries(req.headers)) {
			if (Array.isArray(v)) headers.set(k, v.join(", "));
			else if (typeof v === "string") headers.set(k, v);
		}
		const webReq = new Request(`http://127.0.0.1:${port}${req.url ?? "/"}`, {
			method: req.method ?? "GET",
			headers,
			body: req.method === "GET" || req.method === "HEAD" ? undefined : body,
		});
		const webRes = await handler(webReq);
		res.statusCode = webRes.status;
		webRes.headers.forEach((value, key) => res.setHeader(key, value));
		res.end(Buffer.from(await webRes.arrayBuffer()));
	});
	server.listen(port, "0.0.0.0");
}
