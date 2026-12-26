import type { RateLimitBinding } from "@phishing/shared";
import type { Context } from "hono";
import type { ApiAppEnv } from "../types";

export function getClientIp(c: Context<ApiAppEnv>): string {
	const cfIp = c.req.header("cf-connecting-ip")?.trim();
	if (cfIp) return cfIp;
	const xff = c.req.header("x-forwarded-for")?.split(",")[0]?.trim();
	if (xff) return xff;
	return "unknown";
}

export async function enforceRateLimit(
	c: Context<ApiAppEnv>,
	limiter: RateLimitBinding | undefined,
	scope: "login" | "submission",
): Promise<Response | null> {
	if (!limiter) return null;
	const ip = getClientIp(c);
	const result = await limiter.limit({ key: `${scope}:${ip}` });
	if (result.success) return null;

	return c.json(
		{
			error: "Too many requests. Please try again shortly.",
			code: "RATE_LIMITED",
		},
		429,
		{
			"Retry-After": "60",
			"Cache-Control": "no-store",
		},
	);
}

/**
 * Optional Cloudflare Turnstile verification — active only when `TURNSTILE_SECRET_KEY`
 * is set in Worker secrets.
 */
export async function verifyTurnstileIfConfigured(
	c: Context<ApiAppEnv>,
	token: string | null | undefined,
	fetchImpl: typeof fetch = fetch,
): Promise<Response | null> {
	const secret = c.env.TURNSTILE_SECRET_KEY?.trim();
	if (!secret) return null;

	if (!token || token.trim().length === 0) {
		return c.json(
			{
				error: "Turnstile verification required.",
				code: "TURNSTILE_REQUIRED",
			},
			403,
			{ "Cache-Control": "no-store" },
		);
	}

	const form = new URLSearchParams();
	form.set("secret", secret);
	form.set("response", token.trim());
	const ip = getClientIp(c);
	if (ip !== "unknown") {
		form.set("remoteip", ip);
	}

	try {
		const res = await fetchImpl("https://challenges.cloudflare.com/turnstile/v0/siteverify", {
			method: "POST",
			headers: { "content-type": "application/x-www-form-urlencoded" },
			body: form.toString(),
		});
		if (!res.ok) {
			return c.json({ error: "Turnstile verification failed.", code: "TURNSTILE_FAILED" }, 403, {
				"Cache-Control": "no-store",
			});
		}
		const payload = (await res.json()) as { success?: boolean };
		if (!payload.success) {
			return c.json({ error: "Turnstile verification failed.", code: "TURNSTILE_FAILED" }, 403, {
				"Cache-Control": "no-store",
			});
		}
		return null;
	} catch {
		return c.json({ error: "Turnstile verification unavailable.", code: "TURNSTILE_ERROR" }, 403, {
			"Cache-Control": "no-store",
		});
	}
}
