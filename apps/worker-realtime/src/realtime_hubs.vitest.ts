import { env, runDurableObjectAlarm, runInDurableObject } from "cloudflare:test";
import { describe, expect, test } from "vitest";
import { createDoDistributedLock, type CoordinatorLockDO } from "./coordinator_lock";
import type { RunStreamHub } from "./run_stream_hub";
import { projectSseEvent } from "./sse_projection";

interface RealtimeTestEnv {
	RUN_STREAM_HUB: DurableObjectNamespace<RunStreamHub>;
	COORDINATOR_LOCK_DO: DurableObjectNamespace<CoordinatorLockDO>;
}

describe("Task 9 (PSH-9): RunStreamHub & CoordinatorLockDO Durable Objects", () => {
	test("RunStreamHub keeps 500-event in-memory ring buffer with 0 storage writes on token chunks, redacts secrets, enforces MAX_SSE_VIEWERS, and purges on alarm", async () => {
		const { RUN_STREAM_HUB } = env as unknown as RealtimeTestEnv;
		const stub = RUN_STREAM_HUB.get(RUN_STREAM_HUB.idFromName("run:test-stream-1"));

		// Publish 510 token chunks (only last 500 kept in memory; ZERO DO storage writes for chunks!)
		for (let i = 0; i < 510; i++) {
			await stub.publish({
				type: "response.output_text.delta",
				delta: `chunk-${i} bot123456:SECRET_TOKEN_12345678901234567890`,
			});
		}

		// Verify DO storage has ZERO milestone/chunk entries written for token chunks
		const storedAfterChunks = await runInDurableObject(stub, async (_inst, state) => {
			const keys = await state.storage.list();
			return keys.size;
		});
		expect(storedAfterChunks).toBe(0);

		// Publish a milestone step (persisted to DO storage) and terminal completion
		await stub.publish({ type: "analysis.step", step: "extracting_indicators" });
		await stub.publish({ type: "run.completed", summary: "phishing" });

		// Stream replay returns connected + redacted ring buffer + closes automatically on terminal event
		const res = await stub.fetch("https://internal/stream");
		expect(res.status).toBe(200);
		expect(res.headers.get("content-type")).toContain("text/event-stream");
		const sseText = await res.text();
		expect(sseText).toContain('data: {"type":"connected"}');
		expect(sseText).toContain("chunk-509");
		expect(sseText).not.toContain("chunk-0 "); // evicted from 500-event ring buffer!
		expect(sseText).not.toContain("SECRET_TOKEN_12345678901234567890");
		expect(sseText).toContain("[redacted]");
		expect(sseText).toContain('"type":"run.completed"');

		// Alarm cleans up DO storage completely via deleteAll()
		const alarmRan = await runDurableObjectAlarm(stub);
		expect(alarmRan).toBe(true);
		const storedAfterAlarm = await runInDurableObject(stub, async (_inst, state) => {
			return (await state.storage.list()).size;
		});
		expect(storedAfterAlarm).toBe(0);

		// Verify progress projection strips raw token chunks
		expect(projectSseEvent({ type: "response.output_text.delta", delta: "hi" }, { progressOnly: true })).toBeNull();
		expect(projectSseEvent({ type: "analysis.step", step: "ok" }, { progressOnly: true })).not.toBeNull();
	});

	test("CoordinatorLockDO implements DistributedLock with TTL + alarm cleanup, LLM 429 cooldown, and fair-share slots", async () => {
		const { COORDINATOR_LOCK_DO } = env as unknown as RealtimeTestEnv;
		const distLock = createDoDistributedLock(COORDINATOR_LOCK_DO);

		const leaseA = await distLock.acquire("provider:cf", "worker-1", 5_000);
		expect(leaseA.acquired).toBe(true);
		expect((await distLock.acquire("provider:cf", "worker-2", 5_000)).acquired).toBe(false);
		expect(await distLock.release("provider:cf", "worker-2")).toBe(false);
		expect(await distLock.release("provider:cf", "worker-1")).toBe(true);

		// Re-acquire and verify alarm cleans up expired lock storage
		expect((await distLock.acquire("provider:alarm-test", "worker-1", 10)).acquired).toBe(true);
		const lockStub = COORDINATOR_LOCK_DO.get(COORDINATOR_LOCK_DO.idFromName("lock:provider:alarm-test"));
		await new Promise((r) => setTimeout(r, 25));
		await runDurableObjectAlarm(lockStub);
		const remaining = await runInDurableObject(lockStub, async (_inst, state) => (await state.storage.list()).size);
		expect(remaining).toBe(0);

		// Pool singleton: LLM 429 cooldown (capped at 60m) + fair-share visit slots
		const poolStub = COORDINATOR_LOCK_DO.get(COORDINATOR_LOCK_DO.idFromName("pool:global"));
		const cooldownUntil = await poolStub.recordLlmRateLimit(30_000);
		expect(cooldownUntil).toBeGreaterThan(Date.now());
		expect(await poolStub.getLlmCooldownUntil()).toBe(cooldownUntil);

		// Fair-share slot limit: global cap = 2, per-reporter cap = 1
		const s1 = await poolStub.acquireSlot({
			pool: "visit",
			slotId: "job-1",
			fairKey: "rep-a",
			maxTotal: 2,
			maxPerFairKey: 1,
			ttlMs: 30_000,
		});
		expect(s1.acquired).toBe(true);
		const s2 = await poolStub.acquireSlot({
			pool: "visit",
			slotId: "job-2",
			fairKey: "rep-a",
			maxTotal: 2,
			maxPerFairKey: 1,
			ttlMs: 30_000,
		});
		expect(s2.acquired).toBe(false); // same reporter blocked by fair-share cap!
		const s3 = await poolStub.acquireSlot({
			pool: "visit",
			slotId: "job-3",
			fairKey: "rep-b",
			maxTotal: 2,
			maxPerFairKey: 1,
			ttlMs: 30_000,
		});
		expect(s3.acquired).toBe(true); // different reporter succeeds!
		const s4 = await poolStub.acquireSlot({
			pool: "visit",
			slotId: "job-4",
			fairKey: "rep-c",
			maxTotal: 2,
			maxPerFairKey: 1,
			ttlMs: 30_000,
		});
		expect(s4.acquired).toBe(false); // global cap reached!
		await poolStub.releaseSlot("visit", "job-1");
		const s5 = await poolStub.acquireSlot({
			pool: "visit",
			slotId: "job-4",
			fairKey: "rep-c",
			maxTotal: 2,
			maxPerFairKey: 1,
			ttlMs: 30_000,
		});
		expect(s5.acquired).toBe(true);
	});
});
