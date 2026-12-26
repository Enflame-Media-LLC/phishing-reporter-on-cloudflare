import { createRoute, OpenAPIHono, z } from "@hono/zod-openapi";
import type { ApiAppEnv } from "../types";
import { ErrorResponseSchema, getDefaultEdgeCache, scheduleBackground } from "./schemas";

const DOMAIN_PATTERN = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$/i;

const getFaviconRoute = createRoute({
	method: "get",
	path: "/api/favicons/{domain}",
	operationId: "getFavicon",
	tags: ["Public"],
	summary: "Serve a pre-normalized PNG favicon from D1/R2 + Edge Cache (0 env.IMAGES calls).",
	request: {
		params: z.object({ domain: z.string().min(3).max(253) }),
	},
	responses: {
		200: {
			description: "Normalized PNG favicon",
			content: { "image/png": { schema: z.string().openapi({ format: "binary" }) } },
		},
		400: { description: "Invalid domain", content: { "application/json": { schema: ErrorResponseSchema } } },
		404: { description: "Favicon not cached yet", content: { "application/json": { schema: ErrorResponseSchema } } },
	},
});

export function createFaviconsRouter(): OpenAPIHono<ApiAppEnv> {
	const router = new OpenAPIHono<ApiAppEnv>();

	router.openapi(getFaviconRoute, async (c) => {
		const rawDomain = c.req.valid("param").domain.trim().toLowerCase().replace(/\.$/, "");
		if (!DOMAIN_PATTERN.test(rawDomain)) {
			return c.json({ error: "Invalid domain.", code: "INVALID_DOMAIN" }, 400);
		}

		const cache = getDefaultEdgeCache();
		const cacheKey = new Request(c.req.url, { method: "GET" });
		const cached = cache ? await cache.match(cacheKey) : undefined;
		if (cached) return cached as never;

		const runtime = c.get("runtime");
		const record = await runtime.repos.favicons.get(rawDomain);
		if (!record || record.status !== "found" || !record.png) {
			scheduleBackground(c, runtime.repos.favicons.enqueueRefresh(rawDomain));
			return c.json({ error: "Favicon not available yet.", code: "NOT_FOUND" }, 404, {
				"Cache-Control": "public, max-age=60",
			});
		}

		// Copy into a clean ArrayBuffer-backed Uint8Array so Response accepts it cleanly;
		// NEVER invokes env.IMAGES on GET.
		const pngBytes = new Uint8Array(record.png);
		const res = new Response(pngBytes, {
			status: 200,
			headers: {
				"Content-Type": "image/png",
				"Content-Length": String(pngBytes.byteLength),
				"Cache-Control": "public, max-age=604800",
				ETag: `"favicon-${rawDomain}-${record.version ?? "1"}"`,
				"X-Content-Type-Options": "nosniff",
			},
		});
		if (cache) scheduleBackground(c, cache.put(cacheKey, res.clone()));
		return res as never;
	});

	return router;
}
