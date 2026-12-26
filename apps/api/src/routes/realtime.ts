import { OpenAPIHono } from "@hono/zod-openapi";
import { analysisRuns } from "@phishing/db";
import { isId, parseId } from "@phishing/shared";
import { eq } from "drizzle-orm";
import { getClientIp } from "../middleware/rate_limit";
import type { ApiAppEnv } from "../types";

async function recordExistsForRealtime(runtime: ApiAppEnv["Variables"]["runtime"], id: string): Promise<boolean> {
	if (!isId(id)) return false;
	const numericId = parseId(id);
	if (numericId === undefined) return false;
	const submission = await runtime.repos.submissions.get(numericId);
	if (submission) return true;
	const [run] = await runtime.db
		.select({ id: analysisRuns.id })
		.from(analysisRuns)
		.where(eq(analysisRuns.id, numericId))
		.limit(1);
	return Boolean(run);
}

export function createRealtimeRouter(): OpenAPIHono<ApiAppEnv> {
	const router = new OpenAPIHono<ApiAppEnv>();

	/**
	 * SSE stream proxy to `RunStreamHub` DO.
	 * Verifies `isId(id)` AND D1 record existence BEFORE calling `idFromName`
	 * so 404 scanner traffic NEVER instantiates empty Durable Objects.
	 */
	router.get("/api/stream/:id", async (c) => {
		const id = c.req.param("id");
		const runtime = c.get("runtime");
		if (!(await recordExistsForRealtime(runtime, id))) {
			return c.json({ error: "Stream target not found.", code: "NOT_FOUND" }, 404, {
				"Cache-Control": "no-store",
			});
		}

		if (!c.env.RUN_STREAM_HUB) {
			return c.json({ error: "Realtime hub unavailable.", code: "SERVICE_UNAVAILABLE" }, 503);
		}

		const stub = c.env.RUN_STREAM_HUB.get(c.env.RUN_STREAM_HUB.idFromName(id));
		const lastEventId = c.req.header("last-event-id");
		const headers = new Headers({ Accept: "text/event-stream" });
		if (lastEventId) headers.set("Last-Event-ID", lastEventId);

		return stub.fetch("https://run-stream-hub/stream", {
			method: "GET",
			headers,
		});
	});

	/**
	 * WebSocket live-visit proxy to `LiveVisitHub` DO.
	 * Enforces D1 existence check BEFORE instantiating `LIVE_VISIT_HUB`, returns `426` on plain HTTP GET,
	 * and strips untrusted internal headers while forwarding `cf-connecting-ip` as `x-viewer-ip`.
	 */
	router.get("/api/live/:id/socket", async (c) => {
		const id = c.req.param("id");
		const runtime = c.get("runtime");
		if (!(await recordExistsForRealtime(runtime, id))) {
			return c.json({ error: "Live session not found.", code: "NOT_FOUND" }, 404, {
				"Cache-Control": "no-store",
			});
		}

		const upgrade = c.req.header("upgrade")?.toLowerCase();
		if (upgrade !== "websocket") {
			return c.json({ error: "WebSocket upgrade required.", code: "UPGRADE_REQUIRED" }, 426, {
				Upgrade: "websocket",
				"Cache-Control": "no-store",
			});
		}

		if (!c.env.LIVE_VISIT_HUB) {
			return c.json({ error: "Live hub unavailable.", code: "SERVICE_UNAVAILABLE" }, 503);
		}

		const stub = c.env.LIVE_VISIT_HUB.get(c.env.LIVE_VISIT_HUB.idFromName(id));
		const forwardedHeaders = new Headers();
		const forwardList = [
			"upgrade",
			"connection",
			"sec-websocket-key",
			"sec-websocket-version",
			"sec-websocket-protocol",
		];
		for (const key of forwardList) {
			const val = c.req.header(key);
			if (val) forwardedHeaders.set(key, val);
		}
		forwardedHeaders.set("x-viewer-ip", getClientIp(c));

		const incomingUrl = new URL(c.req.url);
		const targetUrl = new URL("https://live-visit-hub/connect");
		const viewerId = incomingUrl.searchParams.get("viewerId");
		if (viewerId) targetUrl.searchParams.set("viewerId", viewerId);

		return stub.fetch(targetUrl.toString(), {
			method: "GET",
			headers: forwardedHeaders,
		});
	});

	return router;
}
