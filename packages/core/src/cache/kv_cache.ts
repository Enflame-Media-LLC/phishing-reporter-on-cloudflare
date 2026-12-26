/**
 * Low-write read-heavy TTL cache wrapper over Cloudflare KV (`APP_CACHE_KV`).
 * Reserved for low-cardinality items (Cloudflare Access JWKS, TLD WHOIS referrals,
 * NRD ETags, popular-domain snapshots) — never for per-domain DNS or 1-minute cursors.
 */
export interface KvCache {
	getText(key: string): Promise<string | null>;
	setText(key: string, value: string, ttlSeconds: number): Promise<void>;
	getJson<T>(key: string): Promise<T | null>;
	setJson<T>(key: string, value: T, ttlSeconds: number): Promise<void>;
	delete(key: string): Promise<void>;
}

export class CloudflareKvCache implements KvCache {
	constructor(private readonly kv: KVNamespace) {}

	async getText(key: string): Promise<string | null> {
		return this.kv.get(key, "text");
	}

	async setText(key: string, value: string, ttlSeconds: number): Promise<void> {
		const ttl = Math.max(60, Math.floor(ttlSeconds));
		await this.kv.put(key, value, { expirationTtl: ttl });
	}

	async getJson<T>(key: string): Promise<T | null> {
		return (await this.kv.get(key, "json")) as T | null;
	}

	async setJson<T>(key: string, value: T, ttlSeconds: number): Promise<void> {
		const ttl = Math.max(60, Math.floor(ttlSeconds));
		await this.kv.put(key, JSON.stringify(value), { expirationTtl: ttl });
	}

	async delete(key: string): Promise<void> {
		await this.kv.delete(key);
	}
}

export class MemoryKvCache implements KvCache {
	private readonly store = new Map<string, { value: string; expiresAt: number }>();

	constructor(private readonly now: () => number = () => Date.now()) {}

	async getText(key: string): Promise<string | null> {
		const entry = this.store.get(key);
		if (!entry) return null;
		if (entry.expiresAt <= this.now()) {
			this.store.delete(key);
			return null;
		}
		return entry.value;
	}

	async setText(key: string, value: string, ttlSeconds: number): Promise<void> {
		this.store.set(key, {
			value,
			expiresAt: this.now() + Math.max(1, ttlSeconds) * 1000,
		});
	}

	async getJson<T>(key: string): Promise<T | null> {
		const raw = await this.getText(key);
		if (raw === null) return null;
		return JSON.parse(raw) as T;
	}

	async setJson<T>(key: string, value: T, ttlSeconds: number): Promise<void> {
		await this.setText(key, JSON.stringify(value), ttlSeconds);
	}

	async delete(key: string): Promise<void> {
		this.store.delete(key);
	}
}
