import {
	CloudflareKvCache,
	type CoreRuntime,
	createCloudflareImageProcessor,
	createCoreRepos,
	createDohDnsClient,
	createPort43WhoisClient,
	optionalOpenAIClient,
} from "@phishing/core";
import { dispatchToTierQueue } from "@phishing/core/queues";
import {
	createD1Db,
	type DistributedLock,
	type LockAcquireResult,
	MemoryDistributedLock,
	R2BlobStore,
	R2SampleStore,
} from "@phishing/db";
import type { CloudflareEnv } from "@phishing/shared";

function createCoordinatorLock(namespace: DurableObjectNamespace | undefined): DistributedLock {
	if (!namespace) return new MemoryDistributedLock();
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

export function buildJobsCoreRuntime(env: CloudflareEnv): CoreRuntime {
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
		enqueueJob: async (msg) => {
			await dispatchToTierQueue(env, msg);
		},
	};
}

export async function getSharedLlmCooldownUntil(env: CloudflareEnv): Promise<number> {
	if (!env.COORDINATOR_LOCK_DO) return 0;
	try {
		const stub = env.COORDINATOR_LOCK_DO.get(env.COORDINATOR_LOCK_DO.idFromName("pool:global"));
		const res = await stub.fetch("https://coordinator-lock/llm-cooldown", { method: "GET" });
		if (!res.ok) return 0;
		const body = await res.json<{ cooldownUntil?: number }>();
		return typeof body.cooldownUntil === "number" ? body.cooldownUntil : 0;
	} catch {
		return 0;
	}
}

export async function reportSharedLlmCooldown(env: CloudflareEnv, durationMs: number): Promise<void> {
	if (!env.COORDINATOR_LOCK_DO) return;
	try {
		const stub = env.COORDINATOR_LOCK_DO.get(env.COORDINATOR_LOCK_DO.idFromName("pool:global"));
		await stub.fetch("https://coordinator-lock/llm-cooldown", {
			method: "POST",
			headers: { "content-type": "application/json" },
			body: JSON.stringify({ durationMs }),
		});
	} catch {
		// Best-effort cooldown coordination.
	}
}
