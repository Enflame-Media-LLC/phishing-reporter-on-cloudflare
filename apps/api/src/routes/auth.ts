import { createRoute, OpenAPIHono, z } from "@hono/zod-openapi";
import {
	createOperatorSessionToken,
	operatorClearSessionCookieHeader,
	operatorSessionCookieHeader,
	safeOperatorRedirect,
	verifyOperatorPassword,
} from "@phishing/core";
import { detectOperatorAuth } from "../middleware/auth";
import { enforceRateLimit } from "../middleware/rate_limit";
import type { ApiAppEnv } from "../types";
import { ErrorResponseSchema } from "./schemas";

const LoginBodySchema = z
	.object({
		password: z.string().min(1),
		next: z.string().optional(),
	})
	.openapi("LoginRequest");

const LoginResponseSchema = z
	.object({
		ok: z.literal(true),
		redirectTo: z.string(),
	})
	.openapi("LoginResponse");

const LogoutResponseSchema = z
	.object({
		ok: z.literal(true),
	})
	.openapi("LogoutResponse");

const AuthMeResponseSchema = z
	.object({
		authenticated: z.boolean(),
		method: z.enum(["cookie", "basic", "cf_access"]).nullable(),
	})
	.openapi("AuthMeResponse");

const loginRoute = createRoute({
	method: "post",
	path: "/api/auth/login",
	operationId: "authLogin",
	tags: ["Auth"],
	summary: "Authenticate as an operator and issue a host-only session cookie.",
	request: {
		body: {
			required: true,
			content: { "application/json": { schema: LoginBodySchema } },
		},
	},
	responses: {
		200: { description: "Authenticated", content: { "application/json": { schema: LoginResponseSchema } } },
		401: { description: "Invalid credentials", content: { "application/json": { schema: ErrorResponseSchema } } },
		429: { description: "Rate limited", content: { "application/json": { schema: ErrorResponseSchema } } },
	},
});

const logoutRoute = createRoute({
	method: "post",
	path: "/api/auth/logout",
	operationId: "authLogout",
	tags: ["Auth"],
	summary: "Clear the operator session cookie.",
	responses: {
		200: { description: "Logged out", content: { "application/json": { schema: LogoutResponseSchema } } },
	},
});

const meRoute = createRoute({
	method: "get",
	path: "/api/auth/me",
	operationId: "authMe",
	tags: ["Auth"],
	summary: "Inspect current operator authentication state.",
	responses: {
		200: { description: "Authentication state", content: { "application/json": { schema: AuthMeResponseSchema } } },
	},
});

export function createAuthRouter(): OpenAPIHono<ApiAppEnv> {
	const router = new OpenAPIHono<ApiAppEnv>();

	router.openapi(loginRoute, async (c) => {
		const limited = await enforceRateLimit(c, c.env.LOGIN_RATE_LIMITER, "login");
		if (limited) return limited as never;

		const body = c.req.valid("json");
		const envRecord = c.env as unknown as Record<string, unknown>;
		const valid = await verifyOperatorPassword(body.password, envRecord);
		if (!valid) {
			return c.json({ error: "Invalid operator password.", code: "INVALID_CREDENTIALS" }, 401, {
				"Cache-Control": "no-store",
			});
		}

		const token = await createOperatorSessionToken(envRecord);
		if (!token) {
			return c.json({ error: "Operator authentication is not configured.", code: "AUTH_UNCONFIGURED" }, 401, {
				"Cache-Control": "no-store",
			});
		}

		const url = new URL(c.req.url);
		const secure = url.protocol === "https:" || c.req.header("x-forwarded-proto") === "https";
		c.header("Set-Cookie", operatorSessionCookieHeader(token, secure));
		c.header("Cache-Control", "no-store");
		return c.json({ ok: true as const, redirectTo: safeOperatorRedirect(body.next) }, 200);
	});

	router.openapi(logoutRoute, (c) => {
		const url = new URL(c.req.url);
		const secure = url.protocol === "https:" || c.req.header("x-forwarded-proto") === "https";
		c.header("Set-Cookie", operatorClearSessionCookieHeader(secure));
		c.header("Cache-Control", "no-store");
		return c.json({ ok: true as const }, 200);
	});

	router.openapi(meRoute, async (c) => {
		const method = await detectOperatorAuth(c);
		c.header("Cache-Control", "no-store");
		return c.json({ authenticated: method !== null, method }, 200);
	});

	return router;
}
