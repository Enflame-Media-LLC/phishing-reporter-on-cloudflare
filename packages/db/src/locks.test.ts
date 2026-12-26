import { describe, expect, test } from "vitest";
import { MemoryDistributedLock, withLock } from "./locks";

describe("MemoryDistributedLock", () => {
	test("enforces mutual exclusion, TTL expiration, owner-checked release, and withLock cleanup", async () => {
		let nowMs = 1_000_000;
		const lock = new MemoryDistributedLock(() => nowMs);

		const leaseA = await lock.acquire("provider:cf", "worker-a", 10_000);
		expect(leaseA.acquired).toBe(true);

		// Competing owner fails while lease active
		const leaseB = await lock.acquire("provider:cf", "worker-b", 10_000);
		expect(leaseB.acquired).toBe(false);

		// Wrong owner cannot release
		expect(await lock.release("provider:cf", "worker-b")).toBe(false);
		expect(await lock.release("provider:cf", "worker-a")).toBe(true);
		expect(await lock.release("provider:cf", "worker-a")).toBe(false);

		// Acquire again and let TTL expire
		expect((await lock.acquire("provider:cf", "worker-a", 5_000)).acquired).toBe(true);
		nowMs += 5_001;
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
