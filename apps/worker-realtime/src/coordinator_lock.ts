import { DurableObject } from "cloudflare:workers";
import type { DistributedLock, LockAcquireResult } from "@phishing/db";
import type { CloudflareEnv } from "@phishing/shared";

const MAX_LOCK_TTL_MS = 60 * 60 * 1000;
const MAX_LLM_COOLDOWN_MS = 60 * 60 * 1000;
const LOCK_KEY = "lease";
const LLM_COOLDOWN_KEY = "llm_cooldown_until";
const SLOTS_PREFIX = "slots:";

interface LockRecord {
	owner: string;
	expiresAt: number;
}

interface SlotEntry {
	slotId: string;
	fairKey?: string;
	expiresAt: number;
}

export interface AcquireSlotInput {
	pool: string;
	slotId: string;
	fairKey?: string;
	maxTotal: number;
	maxPerFairKey?: number;
	ttlMs: number;
}

/**
 * Strongly consistent Durable Object coordinating:
 * - Sharded mutexes (`idFromName("lock:<key>")`) with mandatory TTL + alarm `deleteAll()`.
 * - Global pool singleton (`idFromName("pool:global")`) for LLM 429 cooldown & Browser Fabric / fair-share visit slots.
 */
export class CoordinatorLockDO extends DurableObject<CloudflareEnv> {
	async acquireLock(owner: string, ttlMs: number): Promise<LockAcquireResult> {
		const boundedTtl = Math.max(1, Math.min(Math.floor(ttlMs), MAX_LOCK_TTL_MS));
		const now = Date.now();
		const existing = await this.ctx.storage.get<LockRecord>(LOCK_KEY);
		if (existing && existing.expiresAt > now && existing.owner !== owner) {
			return { acquired: false };
		}
		const expiresAt = now + boundedTtl;
		await this.ctx.storage.put<LockRecord>(LOCK_KEY, { owner, expiresAt });
		await this.ctx.storage.setAlarm(expiresAt + 10);
		return { acquired: true, expiresAt };
	}

	async renewLock(owner: string, ttlMs: number): Promise<LockAcquireResult> {
		const boundedTtl = Math.max(1, Math.min(Math.floor(ttlMs), MAX_LOCK_TTL_MS));
		const now = Date.now();
		const existing = await this.ctx.storage.get<LockRecord>(LOCK_KEY);
		if (!existing || existing.owner !== owner || existing.expiresAt <= now) {
			return { acquired: false };
		}
		const expiresAt = now + boundedTtl;
		await this.ctx.storage.put<LockRecord>(LOCK_KEY, { owner, expiresAt });
		await this.ctx.storage.setAlarm(expiresAt + 10);
		return { acquired: true, expiresAt };
	}

	async releaseLock(owner: string): Promise<boolean> {
		const existing = await this.ctx.storage.get<LockRecord>(LOCK_KEY);
		if (!existing || existing.owner !== owner) {
			return false;
		}
		await this.ctx.storage.deleteAll();
		return true;
	}

	async getLlmCooldownUntil(): Promise<number> {
		const until = (await this.ctx.storage.get<number>(LLM_COOLDOWN_KEY)) ?? 0;
		return until > Date.now() ? until : 0;
	}

	async recordLlmRateLimit(retryAfterMs: number): Promise<number> {
		const bounded = Math.max(1000, Math.min(Math.floor(retryAfterMs), MAX_LLM_COOLDOWN_MS));
		const now = Date.now();
		const existing = (await this.ctx.storage.get<number>(LLM_COOLDOWN_KEY)) ?? 0;
		const nextUntil = Math.max(existing, now + bounded);
		await this.ctx.storage.put(LLM_COOLDOWN_KEY, nextUntil);
		return nextUntil;
	}

	async acquireSlot(input: AcquireSlotInput): Promise<{ acquired: boolean; activeTotal: number }> {
		const now = Date.now();
		const key = `${SLOTS_PREFIX}${input.pool}`;
		const existing = (await this.ctx.storage.get<SlotEntry[]>(key)) ?? [];
		const active = existing.filter((entry) => entry.expiresAt > now && entry.slotId !== input.slotId);

		if (active.length >= input.maxTotal) {
			if (active.length !== existing.length) {
				await this.ctx.storage.put(key, active);
			}
			return { acquired: false, activeTotal: active.length };
		}

		if (input.fairKey && input.maxPerFairKey !== undefined) {
			const fairCount = active.filter((entry) => entry.fairKey === input.fairKey).length;
			if (fairCount >= input.maxPerFairKey) {
				return { acquired: false, activeTotal: active.length };
			}
		}

		const boundedTtl = Math.max(1000, Math.min(Math.floor(input.ttlMs), MAX_LOCK_TTL_MS));
		active.push({
			slotId: input.slotId,
			fairKey: input.fairKey,
			expiresAt: now + boundedTtl,
		});
		await this.ctx.storage.put(key, active);
		return { acquired: true, activeTotal: active.length };
	}

	async releaseSlot(pool: string, slotId: string): Promise<boolean> {
		const key = `${SLOTS_PREFIX}${pool}`;
		const existing = (await this.ctx.storage.get<SlotEntry[]>(key)) ?? [];
		const next = existing.filter((entry) => entry.slotId !== slotId && entry.expiresAt > Date.now());
		const removed = next.length !== existing.length;
		if (next.length === 0) {
			await this.ctx.storage.delete(key);
		} else {
			await this.ctx.storage.put(key, next);
		}
		return removed;
	}

	async alarm(): Promise<void> {
		const existing = await this.ctx.storage.get<LockRecord>(LOCK_KEY);
		if (existing && existing.expiresAt <= Date.now()) {
			await this.ctx.storage.deleteAll();
		}
	}
}

/** Wraps a `CoordinatorLockDO` namespace binding into `@phishing/db`'s `DistributedLock` interface. */
export function createDoDistributedLock(namespace: DurableObjectNamespace<CoordinatorLockDO>): DistributedLock {
	return {
		async acquire(key: string, owner: string, ttlMs: number): Promise<LockAcquireResult> {
			const stub = namespace.get(namespace.idFromName(`lock:${key}`));
			return stub.acquireLock(owner, ttlMs);
		},
		async renew(key: string, owner: string, ttlMs: number): Promise<LockAcquireResult> {
			const stub = namespace.get(namespace.idFromName(`lock:${key}`));
			return stub.renewLock(owner, ttlMs);
		},
		async release(key: string, owner: string): Promise<boolean> {
			const stub = namespace.get(namespace.idFromName(`lock:${key}`));
			return stub.releaseLock(owner);
		},
	};
}
