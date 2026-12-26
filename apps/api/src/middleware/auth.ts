import { isOperatorAuthorization, isOperatorCookieHeader, verifyCloudflareAccessJwt } from "@phishing/core";
import type { Context, MiddlewareHandler } from "hono";
import type { ApiAppEnv, OperatorAuthMethod } from "../types";
import { normalizeSiteUrl } from "./context";

const SAFE_METHODS = new Set(["GET", "HEAD", "OPTIONS"]);

export async function detectOperatorAuth(c: Context<ApiAppEnv>): Promise<OperatorAuthMethod | null> {
	const envRecord = c.env as unknown as Record<string, unknown>;
	if (await isOperatorCookieHeader(c.req.header("cookie"), envRecord)) {
		return "cookie";
	}
	if (await isOperatorAuthorization(c.req.header("authorization"), envRecord)) {
		return "basic";
	}
	const cfJwt = c.req.header("cf-access-jwt-assertion");
	if (cfJwt) {
		const runtime = c.get("runtime");
		if (await verifyCloudflareAccessJwt(cfJwt, envRecord, { cache: runtime?.kv })) {
			return "cf_access";
		}
	}
	return null;
}

function isSameOriginMutation(c: Context<ApiAppEnv>): boolean {
	const siteOrigin = new URL(normalizeSiteUrl(c.env)).origin;
	const requestOrigin = new URL(c.req.url).origin;
	const allowedOrigins = new Set([siteOrigin, requestOrigin]);

	const originHeader = c.req.header("origin")?.trim();
	if (originHeader) {
		return allowedOrigins.has(originHeader);
	}

	const secFetchSite = c.req.header("sec-fetch-site")?.trim().toLowerCase();
	if (secFetchSite) {
		return secFetchSite === "same-origin" || secFetchSite === "none";
	}

	const referer = c.req.header("referer")?.trim();
	if (referer) {
		try {
			return allowedOrigins.has(new URL(referer).origin);
		} catch {
			return false;
		}
	}

	// Non-browser same-origin test clients omitting Origin/Sec-Fetch-Site/Referer
	// are allowed unless an explicit cross-site header is sent.
	return true;
}

/**
 * Router-level operator authentication guard:
 * - Unauthenticated requests receive `401` JSON with `Cache-Control: no-store` and NO `WWW-Authenticate` header.
 * - Cookie-authenticated mutating requests (`POST`/`PATCH`/`PUT`/`DELETE`) enforce CSRF `Origin`/`Sec-Fetch-Site`.
 * - Every authenticated operator response gets `Cache-Control: no-store`.
 */
export const requireOperator: MiddlewareHandler<ApiAppEnv> = async (c, next) => {
	const method = await detectOperatorAuth(c);
	if (!method) {
		return c.json({ error: "Operator login required.", code: "UNAUTHORIZED" }, 401, { "Cache-Control": "no-store" });
	}

	if (method === "cookie" && !SAFE_METHODS.has(c.req.method.toUpperCase()) && !isSameOriginMutation(c)) {
		return c.json({ error: "Cross-origin mutation rejected.", code: "CSRF_FORBIDDEN" }, 403, {
			"Cache-Control": "no-store",
		});
	}

	c.set("operatorAuthMethod", method);
	await next();
	c.res.headers.set("Cache-Control", "no-store");
};
