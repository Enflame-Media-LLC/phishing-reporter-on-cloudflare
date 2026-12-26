import type { MiddlewareHandler } from "hono";
import type { ApiAppEnv } from "../types";
import { normalizeSiteUrl } from "./context";

export const securityHeadersMiddleware: MiddlewareHandler<ApiAppEnv> = async (c, next) => {
	const forwardedProto = c.req.header("x-forwarded-proto")?.toLowerCase();
	const url = new URL(c.req.url);
	const isLocal = url.hostname === "localhost" || url.hostname === "127.0.0.1";

	if (forwardedProto === "http" && !isLocal) {
		const target = new URL(`${url.pathname}${url.search}`, normalizeSiteUrl(c.env));
		return c.redirect(target.toString(), 308);
	}

	await next();

	if (!c.res.headers.has("X-Content-Type-Options")) {
		c.res.headers.set("X-Content-Type-Options", "nosniff");
	}
	if (!c.res.headers.has("Referrer-Policy")) {
		c.res.headers.set("Referrer-Policy", "strict-origin-when-cross-origin");
	}
	if (!c.res.headers.has("Strict-Transport-Security") && !isLocal) {
		c.res.headers.set("Strict-Transport-Security", "max-age=31536000; includeSubDomains");
	}
	if (!c.res.headers.has("X-Frame-Options") && !c.res.headers.has("Content-Security-Policy")) {
		c.res.headers.set("X-Frame-Options", "DENY");
	}
};
