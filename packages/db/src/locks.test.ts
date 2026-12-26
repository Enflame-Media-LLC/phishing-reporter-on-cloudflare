import { describe, expect, test } from "vitest";
import { MemoryDistributedLock, withLock } from "./locks";

describe("MemoryDistributedLock", () => {
	test("enforces mutual exclusion, TTL expiration, owner-checked release, and withLock cleanup", async () => {
		let nowMs = 1_000_000;
		const lock = new MemoryDistributedLock(() => nowMs);

		const leaseA = await lock.acquire("provider:cf", "worker-a", 10_000);
		expect(leaseA).toEqual({ acquired: true, expiresAt: 1_010_000 });

		// Same owner can re-acquire/extend; invalid TTL rejected
		expect(await lock.acquire("provider:cf", "worker-a", 1)).toEqual({ acquired: true, expiresAt: 1_000_001 });
		await expect(lock.acquire("provider:cf", "worker-a", 0)).rejects.toThrow(RangeError);
		await expect(lock.acquire("provider:cf", "worker-a", 1.5)).rejects.toThrow(RangeError);

		// Restore 10s lease and test renew
		await lock.acquire("provider:cf", "worker-a", 10_000);
		expect(await lock.renew("provider:cf", "worker-a", 15_000)).toEqual({ acquired: true, expiresAt: 1_015_000 });
		expect(await lock.renew("provider:cf", "worker-b", 15_000)).toEqual({ acquired: false });
		expect(await lock.renew("missing:key", "worker-a", 15_000)).toEqual({ acquired: false });
		await expect(lock.renew("provider:cf", "worker-a", 0)).rejects.toThrow(RangeError);
		await expect(lock.renew("provider:cf", "worker-a", 1.5)).rejects.toThrow(RangeError);

		// Competing owner fails while lease active
		const leaseB = await lock.acquire("provider:cf", "worker-b", 10_000);
		expect(leaseB.acquired).toBe(false);

		// Wrong owner cannot release
		expect(await lock.release("provider:cf", "worker-b")).toBe(false);
		expect(await lock.release("provider:cf", "worker-a")).toBe(true);
		expect(await lock.release("provider:cf", "worker-a")).toBe(false);

		// Acquire again and test exact TTL boundary expiration (expiresAt <= currentMs)
		expect((await lock.acquire("provider:cf", "worker-a", 5_000)).acquired).toBe(true);
		nowMs += 5_000;
		expect(await lock.renew("provider:cf", "worker-a", 5_000)).toEqual({ acquired: false });
		expect((await lock.acquire("provider:cf", "worker-b", 5_000)).acquired).toBe(true);

		// withLock executes critical section and always releases even on throw
		const res = await withLock(lock, "job:crit", "owner-1", 5_000, async () => "ok");
		expect(res).toEqual({ executed: true, value: "ok" });

		await expect(
			withLock(lock, "job:crit", "owner-1", 5_000, async () => {
				throw new Error("boom");
			}),
		).rejects.toThrow("boom");

		// Lock was released despite throw
		expect((await lock.acquire("job:crit", "owner-2", 5_000)).acquired).toBe(true);
		// When already locked, withLock returns executed: false without throwing
		const skipped = await withLock(lock, "job:crit", "owner-3", 5_000, async () => "never");
		expect(skipped).toEqual({ executed: false });
	});
});
