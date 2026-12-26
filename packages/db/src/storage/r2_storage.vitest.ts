import { env } from "cloudflare:test";
import { describe, expect, test } from "vitest";
import {
	D1_JSON_OVERFLOW_THRESHOLD_BYTES,
	extractR2OverflowHashes,
	isR2JsonOverflowRef,
	packD1Json,
	R2BlobStore,
	R2SampleStore,
	unpackD1Json,
} from "./index";

interface TestStorageEnv {
	ARTIFACTS_BUCKET: R2Bucket;
	SAMPLES_BUCKET: R2Bucket;
}

describe("Cloudflare R2 storage adapters (workerd Miniflare R2)", () => {
	test("R2BlobStore stores, deduplicates, streams, verifies, lists, and deletes blobs", async () => {
		const { ARTIFACTS_BUCKET } = env as unknown as TestStorageEnv;
		const store = new R2BlobStore(ARTIFACTS_BUCKET);
		const bytes = new TextEncoder().encode("r2-worker-evidence-blob");

		const first = await store.putBlob(bytes, { contentType: "application/octet-stream" });
		expect(first.deduplicated).toBe(false);
		expect(first.size).toBe(bytes.byteLength);

		const second = await store.putBlob(bytes, { contentType: "application/octet-stream" });
		expect(second.deduplicated).toBe(true);

		const readBack = await store.getBlob(first.sha256, { verify: true });
		expect(readBack).toEqual(bytes);

		const streamObj = await store.getBlobStream(first.sha256);
		expect(streamObj).not.toBeNull();
		const streamedBytes = new Uint8Array(await new Response(streamObj!.body).arrayBuffer());
		expect(streamedBytes).toEqual(bytes);

		const listed = await store.listBlobKeys();
		expect(listed.keys.some((item) => item.key === first.key)).toBe(true);

		await store.deleteBlob(first.sha256);
		expect(await store.headBlob(first.sha256)).toBeNull();
	});

	test("R2SampleStore writes AES-256 infected ZIP into SAMPLES_BUCKET and verifies round-trip", async () => {
		const { SAMPLES_BUCKET } = env as unknown as TestStorageEnv;
		const store = new R2SampleStore(SAMPLES_BUCKET);
		const sampleBytes = new TextEncoder().encode("MOCK-MALWARE-PAYLOAD-FOR-R2-TEST");
		const now = new Date("2026-12-25T20:30:00.000Z");

		const stored = await store.putSample({
			bytes: sampleBytes,
			remoteName: "invoice.js",
			now,
			retentionDays: 14,
		});
		expect(stored.displayName).toBe("invoice.js");
		expect(stored.sizeBytes).toBe(sampleBytes.byteLength);

		const rawR2Object = await SAMPLES_BUCKET.get(stored.key);
		expect(rawR2Object).not.toBeNull();
		expect(rawR2Object!.customMetadata?.sha256).toBe(stored.sha256);
		expect(rawR2Object!.customMetadata?.displayName).toBe("invoice.js");
		// Consume body stream cleanly for workerd isolated storage cleanup
		await rawR2Object!.arrayBuffer();

		const decrypted = await store.getSample(stored.sha256);
		expect(decrypted).toEqual(sampleBytes);
	});

	test("packD1Json / unpackD1Json spill 1.5 MiB payload into R2 ARTIFACTS_BUCKET and hydrate identically", async () => {
		const { ARTIFACTS_BUCKET } = env as unknown as TestStorageEnv;
		const blobs = new R2BlobStore(ARTIFACTS_BUCKET);
		const big = {
			kind: "analysis_run",
			body: "A".repeat(1_500_000),
			threshold: D1_JSON_OVERFLOW_THRESHOLD_BYTES,
		};

		const packed = await packD1Json(big, blobs);
		expect(isR2JsonOverflowRef(packed)).toBe(true);
		if (!isR2JsonOverflowRef(packed)) throw new Error("expected $r2Ref");

		expect(extractR2OverflowHashes(JSON.stringify(packed))).toEqual([packed.$r2Ref]);
		const unpacked = await unpackD1Json<typeof big>(packed, blobs);
		expect(unpacked).toEqual(big);
	});
});
