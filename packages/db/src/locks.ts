export interface LockAcquireResult {
	acquired: boolean;
	expiresAt?: number;
}

/**
 * Distributed mutual-exclusion lease interface.
 * Implemented in-memory for tests (`MemoryDistributedLock`) and backed by
 * `CoordinatorLockDO` in production (`PSH-9`).
 */
export interface DistributedLock {
	acquire(key: string, owner: string, ttlMs: number): Promise<LockAcquireResult>;
	renew(key: string, owner: string, ttlMs: number): Promise<LockAcquireResult>;
	release(key: string, owner: string): Promise<boolean>;
}

export type WithLockResult<T> = { executed: true; value: T } | { executed: false };

export async function withLock<T>(
	lock: DistributedLock,
	key: string,
	owner: string,
	ttlMs: number,
	fn: () => Promise<T>,
): Promise<WithLockResult<T>> {
	const lease = await lock.acquire(key, owner, ttlMs);
	if (!lease.acquired) {
		return { executed: false };
	}
	try {
		const value = await fn();
		return { executed: true, value };
	} finally {
		await lock.release(key, owner);
	}
}

export class MemoryDistributedLock implements DistributedLock {
	private readonly leases = new Map<string, { owner: string; expiresAt: number }>();

	constructor(private readonly now: () => number = () => Date.now()) {}

	async acquire(key: string, owner: string, ttlMs: number): Promise<LockAcquireResult> {
		if (!Number.isSafeInteger(ttlMs) || ttlMs < 1) {
			throw new RangeError(`Lock ttlMs must be a positive integer, received: ${ttlMs}`);
		}
		const currentMs = this.now();
		const existing = this.leases.get(key);
		if (existing && existing.expiresAt > currentMs && existing.owner !== owner) {
			return { acquired: false };
		}
		const expiresAt = currentMs + ttlMs;
		this.leases.set(key, { owner, expiresAt });
		return { acquired: true, expiresAt };
	}

	async renew(key: string, owner: string, ttlMs: number): Promise<LockAcquireResult> {
		if (!Number.isSafeInteger(ttlMs) || ttlMs < 1) {
			throw new RangeError(`Lock ttlMs must be a positive integer, received: ${ttlMs}`);
		}
		const currentMs = this.now();
		const existing = this.leases.get(key);
		if (!existing || existing.owner !== owner || existing.expiresAt <= currentMs) {
			return { acquired: false };
		}
		const expiresAt = currentMs + ttlMs;
		this.leases.set(key, { owner, expiresAt });
		return { acquired: true, expiresAt };
	}

	async release(key: string, owner: string): Promise<boolean> {
		const existing = this.leases.get(key);
		if (!existing || existing.owner !== owner) {
			return false;
		}
		this.leases.delete(key);
		return true;
	}
}
