import { createRoute, OpenAPIHono } from "@hono/zod-openapi";
import { Scalar } from "@scalar/hono-api-reference";
import { coreRuntimeMiddleware, normalizeSiteUrl, reportProductionError } from "./middleware/context";
import { securityHeadersMiddleware } from "./middleware/security_headers";
import { createArtifactsRouter } from "./routes/artifacts";
import { createAuthRouter } from "./routes/auth";
import { createFaviconsRouter } from "./routes/favicons";
import { createFeedsRouter } from "./routes/feeds";
import { createOperatorRouter } from "./routes/operator";
import { createPublicViewsRouter } from "./routes/public_views";
import { createRealtimeRouter } from "./routes/realtime";
import { HealthResponseSchema, scheduleBackground } from "./routes/schemas";
import { createSeoRouter } from "./routes/seo";
import { createSubmissionsRouter } from "./routes/submissions";
import type { ApiAppEnv } from "./types";

const healthRoute = createRoute({
	method: "get",
	path: "/api/health",
	operationId: "getHealth",
	tags: ["System"],
	summary: "Worker liveness and service metadata check.",
	responses: {
		200: { description: "Healthy", content: { "application/json": { schema: HealthResponseSchema } } },
	},
});

export function createApiApp(): OpenAPIHono<ApiAppEnv> {
	const app = new OpenAPIHono<ApiAppEnv>({
		defaultHook: (result, c) => {
			if (!result.success) {
				return c.json(
					{
						error: "Validation failed.",
						code: "VALIDATION_ERROR",
						details: result.error.issues,
					},
					400,
				);
			}
			return undefined;
		},
	});

	app.use("*", securityHeadersMiddleware);
	app.use("*", coreRuntimeMiddleware);

	app.openapi(healthRoute, (c) =>
		c.json(
			{
				ok: true as const,
				service: "psh-api",
				siteUrl: normalizeSiteUrl(c.env),
			},
			200,
		),
	);

	app.route("/", createAuthRouter());
	app.route("/", createOperatorRouter());
	app.route("/", createSubmissionsRouter());
	app.route("/", createPublicViewsRouter());
	app.route("/", createArtifactsRouter());
	app.route("/", createFaviconsRouter());
	app.route("/", createFeedsRouter());
	app.route("/", createRealtimeRouter());
	app.route("/", createSeoRouter());

	app.doc31("/api/openapi.json", (c) => ({
		openapi: "3.1.0",
		info: {
			title: "Phishing Support API",
			version: "1.0.0",
			description: "Cloudflare-native phishing investigation, abuse reporting, and operator API.",
		},
		servers: [{ url: normalizeSiteUrl(c.env) }],
	}));

	app.get(
		"/api/docs",
		Scalar({
			url: "/api/openapi.json",
			pageTitle: "Phishing Support API Reference",
		}),
	);

	app.onError((err, c) => {
		const runtime = c.get("runtime");
		if (runtime) {
			scheduleBackground(
				c,
				reportProductionError(runtime, err, {
					method: c.req.method,
					path: new URL(c.req.url).pathname,
					requestId: c.get("requestId") ?? "unknown",
				}),
			);
		}
		return c.json(
			{
				error: "Internal server error.",
				code: "INTERNAL_ERROR",
			},
			500,
			{ "Cache-Control": "no-store" },
		);
	});

	app.notFound(async (c) => {
		const pathname = new URL(c.req.url).pathname;
		if (pathname.startsWith("/api/") || pathname.startsWith("/feeds/")) {
			return c.json({ error: "Not found.", code: "NOT_FOUND" }, 404);
		}
		if (c.env.ASSETS) {
			return c.env.ASSETS.fetch(c.req.raw);
		}
		return c.json({ error: "Not found.", code: "NOT_FOUND" }, 404);
	});

	return app;
}
