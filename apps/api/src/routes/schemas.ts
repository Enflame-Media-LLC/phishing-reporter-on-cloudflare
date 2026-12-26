import { z } from "@hono/zod-openapi";
import { isId } from "@phishing/shared";

export const SnowflakeIdSchema = z
	.string()
	.refine(isId, { message: "Expected a valid decimal 64-bit Snowflake ID." })
	.openapi({ example: "720575940379279360", description: "Decimal 64-bit Snowflake ID serialized as string." });

export const ErrorResponseSchema = z
	.object({
		error: z.string(),
		code: z.string().optional(),
		details: z.unknown().optional(),
	})
	.openapi("ErrorResponse");

export const HealthResponseSchema = z
	.object({
		ok: z.literal(true),
		service: z.string(),
		siteUrl: z.string(),
	})
	.openapi("HealthResponse");

const SECRET_KEY_PATTERN =
	/(secret|password|token|api[_-]?key|authorization|cookie|private[_-]?key|reporterIp|reporterHeaders|requesterIp|requesterHeaders|trackingTokenHash)/i;

/** Recursively removes backend secrets and private reporter metadata from public payloads. */
export function withoutBackendSecrets<T>(value: T): T {
	if (value === null || value === undefined || typeof value !== "object") {
		return value;
	}
	if (value instanceof Date) {
		return value;
	}
	if (Array.isArray(value)) {
		return value.map((item) => withoutBackendSecrets(item)) as unknown as T;
	}
	const result: Record<string, unknown> = {};
	for (const [key, entry] of Object.entries(value as Record<string, unknown>)) {
		if (SECRET_KEY_PATTERN.test(key)) continue;
		result[key] = withoutBackendSecrets(entry);
	}
	return result as T;
}

export function isoDate(date: Date | null | undefined): string | null {
	return date ? date.toISOString() : null;
}

/** Edge cache helper using FREE Cloudflare `caches.default` (safely no-ops if unavailable). */
export function getDefaultEdgeCache(): Cache | undefined {
	try {
		const cacheStorage = caches as unknown as { default?: Cache };
		return cacheStorage?.default;
	} catch {
		return undefined;
	}
}

export function scheduleBackground(
	ctx: { executionCtx?: { waitUntil(promise: Promise<unknown>): void } },
	promise: Promise<unknown>,
): void {
	try {
		ctx.executionCtx?.waitUntil(promise.catch(() => {}));
	} catch {
		// In direct app.fetch() tests without Workers ExecutionContext, ignore safely.
	}
}
