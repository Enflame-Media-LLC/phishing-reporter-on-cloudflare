import {
	CloudflareKvCache,
	type CoreRuntime,
	createCloudflareImageProcessor,
	createCoreRepos,
	createDohDnsClient,
	createPort43WhoisClient,
	envBool,
	envInt,
	envString,
	optionalOpenAIClient,
	runWithCoreRuntime,
	sha256Hex,
} from "@phishing/core";
import {
	createD1Db,
	type DistributedLock,
	type LockAcquireResult,
	MemoryDistributedLock,
	R2BlobStore,
	R2SampleStore,
} from "@phishing/db";
import { type CloudflareEnv, DEFAULT_SITE_URL, type QueueJobMessage, tierForJobType } from "@phishing/shared";
import type { MiddlewareHandler } from "hono";
import type { ApiAppEnv } from "../types";

export function normalizeSiteUrl(env: CloudflareEnv): string {
	return (env.SITE_URL ?? DEFAULT_SITE_URL).replace(/\/+$/, "");
}

function createCoordinatorLock(namespace: DurableObjectNamespace | undefined): DistributedLock {
	if (!namespace) {
		return new MemoryDistributedLock();
	}
	return {
		async acquire(key: string, owner: string, ttlMs: number): Promise<LockAcquireResult> {
			const stub = namespace.get(namespace.idFromName(key));
			const res = await stub.fetch("https://coordinator-lock/acquire", {
				method: "POST",
				headers: { "content-type": "application/json" },
				body: JSON.stringify({ key, owner, ttlMs }),
			});
			if (!res.ok) return { acquired: false };
			const body = await res.json<{ acquired?: boolean; expiresAt?: number }>();
			return body.acquired ? { acquired: true, expiresAt: body.expiresAt } : { acquired: false };
		},
		async renew(key: string, owner: string, ttlMs: number): Promise<LockAcquireResult> {
			const stub = namespace.get(namespace.idFromName(key));
			const res = await stub.fetch("https://coordinator-lock/renew", {
				method: "POST",
				headers: { "content-type": "application/json" },
				body: JSON.stringify({ key, owner, ttlMs }),
			});
			if (!res.ok) return { acquired: false };
			const body = await res.json<{ acquired?: boolean; expiresAt?: number }>();
			return body.acquired ? { acquired: true, expiresAt: body.expiresAt } : { acquired: false };
		},
		async release(key: string, owner: string): Promise<boolean> {
			const stub = namespace.get(namespace.idFromName(key));
			const res = await stub.fetch("https://coordinator-lock/release", {
				method: "POST",
				headers: { "content-type": "application/json" },
				body: JSON.stringify({ key, owner }),
			});
			if (!res.ok) return false;
			const body = await res.json<{ released?: boolean }>();
			return Boolean(body.released);
		},
	};
}

export async function dispatchQueueMessage(env: CloudflareEnv, message: QueueJobMessage): Promise<void> {
	const tier = message.tier ?? tierForJobType(message.jobType);
	if (tier === "visit" && env.VISIT_QUEUE) {
		await env.VISIT_QUEUE.send(message);
		return;
	}
	if (tier === "bulk" && env.BULK_QUEUE) {
		await env.BULK_QUEUE.send(message);
		return;
	}
	if (env.PRIORITY_QUEUE) {
		await env.PRIORITY_QUEUE.send(message);
	}
}

export function buildCoreRuntime(env: CloudflareEnv): CoreRuntime {
	const db = createD1Db(env.DB);
	const blobs = new R2BlobStore(env.ARTIFACTS_BUCKET);
	const samples = env.SAMPLES_BUCKET ? new R2SampleStore(env.SAMPLES_BUCKET) : undefined;
	const kv = env.APP_CACHE_KV ? new CloudflareKvCache(env.APP_CACHE_KV) : undefined;
	const locks = createCoordinatorLock(env.COORDINATOR_LOCK_DO);
	const repos = createCoreRepos({ db, blobs, locks });
	const dns = createDohDnsClient();
	const whois = createPort43WhoisClient({ dns, kv: env.APP_CACHE_KV });
	const images = env.IMAGES ? createCloudflareImageProcessor(env.IMAGES) : undefined;
	const openai = optionalOpenAIClient(env as unknown as Record<string, unknown>, images);

	return {
		env,
		db,
		repos,
		blobs,
		samples,
		dns,
		whois,
		images,
		openai,
		kv,
		locks,
		enqueueJob: (message) => dispatchQueueMessage(env, message),
	};
}

export const coreRuntimeMiddleware: MiddlewareHandler<ApiAppEnv> = async (c, next) => {
	const runtime = buildCoreRuntime(c.env);
	c.set("runtime", runtime);
	c.set("siteUrl", normalizeSiteUrl(c.env));
	c.set("requestId", c.req.header("cf-ray") ?? crypto.randomUUID());
	await runWithCoreRuntime(runtime, () => next());
};

/**
 * Exception-only production error reporting with D1 dedupe (`error_report_dedupe`).
 * Always invoked via `executionCtx.waitUntil(...)` from `app.onError`.
 */
export async function reportProductionError(
	runtime: CoreRuntime,
	err: unknown,
	context: { method: string; path: string; requestId: string },
): Promise<void> {
	const envRecord = runtime.env as unknown as Record<string, unknown>;
	if (!envBool(envRecord, "GITHUB_ERROR_REPORTING_ENABLED", false)) return;

	const message = err instanceof Error ? err.message : String(err);
	const stackHead = err instanceof Error && err.stack ? err.stack.split("\n").slice(0, 3).join("\n") : message;
	const fingerprint = (await sha256Hex(`${context.method}:${context.path}:${stackHead}`)).slice(0, 32);
	const cooldownMs = envInt(envRecord, "GITHUB_ERROR_REPORTING_UPDATE_COOLDOWN_MS", 3_600_000);

	try {
		const recorded = await runtime.repos.ops.recordErrorOccurrence({
			fingerprint,
			message: message.slice(0, 500),
			cooldownMs,
		});
		if (!recorded.shouldReport) return;

		const token = envString(envRecord, "GITHUB_ERROR_REPORTING_TOKEN");
		const repo = envString(envRecord, "GITHUB_ERROR_REPORTING_REPO");
		if (!token || !repo) return;

		const labels = envString(envRecord, "GITHUB_ERROR_REPORTING_LABELS", "bug,production")
			.split(",")
			.map((l) => l.trim())
			.filter(Boolean);

		await fetch(`https://api.github.com/repos/${repo}/issues`, {
			method: "POST",
			headers: {
				authorization: `Bearer ${token}`,
				accept: "application/vnd.github+json",
				"content-type": "application/json",
				"user-agent": "phishing-support-worker",
			},
			body: JSON.stringify({
				title: `[api] ${context.method} ${context.path}: ${message.slice(0, 120)}`,
				body: `Fingerprint: \`${fingerprint}\`\nRequest ID: \`${context.requestId}\`\nOccurrences: ${recorded.occurrenceCount}\n\n\`\`\`\n${stackHead}\n\`\`\``,
				labels,
			}),
		});
	} catch {
		// Never throw from background error reporting.
	}
}
