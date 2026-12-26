import { describe, expect, test } from "vitest";
import {
	assertSha256Hex,
	blobObjectKey,
	D1_JSON_OVERFLOW_THRESHOLD_BYTES,
	extractR2OverflowHashes,
	isR2JsonOverflowRef,
	MAX_STORED_SAMPLE_BYTES,
	MemoryBlobStore,
	MemorySampleStore,
	packD1Json,
	R2BlobStore,
	R2SampleStore,
	readProtectedSampleArchive,
	SAMPLE_ARCHIVE_PASSWORD,
	sampleObjectKey,
	sanitizeRemoteFilename,
	sha256Hex,
	unpackD1Json,
	writeProtectedSampleArchive,
} from "./index";

describe("BlobStore contract (MemoryBlobStore)", () => {
	test("validates SHA-256 hex format and builds sharded content-addressed keys", () => {
		const valid = "0123456789abcdef".repeat(4);
		expect(assertSha256Hex(valid)).toBe(valid);
		expect(blobObjectKey(valid)).toBe(`blobs/01/23/${valid}`);
		expect(sampleObjectKey(valid)).toBe(`samples/01/23/${valid}.zip`);

		expect(() => assertSha256Hex("ABCD".repeat(16))).toThrow(RangeError);
		expect(() => assertSha256Hex("abc")).toThrow(RangeError);
		expect(() => assertSha256Hex(`../${valid.slice(3)}`)).toThrow(RangeError);
	});

	test("putBlob deduplicates identical payloads, streams bytes, verifies integrity, and lists/deletes keys", async () => {
		const store = new MemoryBlobStore();
		const payload = new TextEncoder().encode("phishing-evidence-payload");
		const expectedHash = await sha256Hex(payload);

		const first = await store.putBlob(payload, { contentType: "text/plain" });
		expect(first).toEqual({
			sha256: expectedHash,
			size: payload.byteLength,
			key: `blobs/${expectedHash.slice(0, 2)}/${expectedHash.slice(2, 4)}/${expectedHash}`,
			deduplicated: false,
		});

		const second = await store.putBlob(payload, { contentType: "text/plain" });
		expect(second.deduplicated).toBe(true);
		expect(second.sha256).toBe(expectedHash);

		const head = await store.headBlob(expectedHash);
		expect(head?.size).toBe(payload.byteLength);
		expect(head?.contentType).toBe("text/plain");

		const readBack = await store.getBlob(expectedHash, { verify: true });
		expect(new TextDecoder().decode(readBack)).toBe("phishing-evidence-payload");

		const streamObj = await store.getBlobStream(expectedHash);
		expect(streamObj).not.toBeNull();
		const streamed = new Uint8Array(await new Response(streamObj!.body).arrayBuffer());
		expect(streamed).toEqual(payload);

		const listed = await store.listBlobKeys();
		expect(listed.keys.map((item) => item.key)).toEqual([first.key]);

		await store.deleteBlob(expectedHash);
		expect(await store.headBlob(expectedHash)).toBeNull();
		expect(await store.getBlobStream(expectedHash)).toBeNull();
		await expect(store.getBlob(expectedHash)).rejects.toThrow(/missing/i);
	});

	test("getBlob with verify: true throws on corrupted bytes", async () => {
		const store = new MemoryBlobStore();
		const payload = new TextEncoder().encode("good-bytes");
		const put = await store.putBlob(payload);
		// Corrupt stored bytes directly via test helper
		store.corruptForTesting(put.sha256, new TextEncoder().encode("evil-bytes"));
		await expect(store.getBlob(put.sha256, { verify: true })).rejects.toThrow(/integrity/i);
		// Without verify, returns raw bytes
		const raw = await store.getBlob(put.sha256, { verify: false });
		expect(new TextDecoder().decode(raw)).toBe("evil-bytes");
	});

	test("listBlobKeys supports prefix filtering and pagination cursor", async () => {
		const store = new MemoryBlobStore();
		await store.putBlob(new TextEncoder().encode("blob-one"));
		await store.putBlob(new TextEncoder().encode("blob-two"));
		await store.putBlob(new TextEncoder().encode("blob-three"));

		const page1 = await store.listBlobKeys({ limit: 2 });
		expect(page1.keys).toHaveLength(2);
		expect(page1.truncated).toBe(true);
		expect(page1.cursor).toBe("2");

		const page2 = await store.listBlobKeys({ limit: 2, cursor: page1.cursor });
		expect(page2.keys).toHaveLength(1);
		expect(page2.truncated).toBe(false);
		expect(page2.cursor).toBeUndefined();

		const unmatched = await store.listBlobKeys({ prefix: "other/" });
		expect(unmatched.keys).toEqual([]);
	});
});

describe("SampleStore contract (MemorySampleStore & AES-256 ZIP)", () => {
	test("sanitizes remote filenames safely", () => {
		expect(sanitizeRemoteFilename("..\\../evil/setup.exe")).toBe("setup.exe");
		expect(sanitizeRemoteFilename(undefined)).toBe("sample.bin");
		expect(sanitizeRemoteFilename("   ")).toBe("sample.bin");
		expect(sanitizeRemoteFilename("invoice (1).pdf")).toBe("invoice__1_.pdf");
	});

	test("round-trips AES-256 infected ZIP archive and rejects wrong password or invalid sizes", async () => {
		const bytes = new TextEncoder().encode("EICAR-TEST-SAMPLE-BYTES-12345");
		const archive = await writeProtectedSampleArchive(bytes, SAMPLE_ARCHIVE_PASSWORD);
		const opened = await readProtectedSampleArchive(archive, SAMPLE_ARCHIVE_PASSWORD);
		expect(opened.entryName).toBe("sample.bin");
		expect(opened.data).toEqual(bytes);

		await expect(readProtectedSampleArchive(archive, "wrong-password")).rejects.toThrow();
		await expect(writeProtectedSampleArchive(bytes, "")).rejects.toThrow();
		await expect(writeProtectedSampleArchive(bytes, "p".repeat(256))).rejects.toThrow();
		await expect(writeProtectedSampleArchive(new Uint8Array(0))).rejects.toThrow(/empty/i);
		await expect(writeProtectedSampleArchive(new Uint8Array(MAX_STORED_SAMPLE_BYTES + 1))).rejects.toThrow(/limit/i);

		const store = new MemorySampleStore();
		const now = new Date("2026-12-25T20:00:00.000Z");
		const stored = await store.putSample({
			bytes,
			remoteName: "../../dropper.exe",
			now,
			retentionDays: 30,
		});
		expect(stored.sizeBytes).toBe(bytes.byteLength);
		expect(stored.displayName).toBe("dropper.exe");
		expect(stored.key).toBe(`samples/${stored.sha256.slice(0, 2)}/${stored.sha256.slice(2, 4)}/${stored.sha256}.zip`);
		expect(stored.expiresAt.getTime()).toBe(now.getTime() + 30 * 86_400_000);

		const head = await store.headSample(stored.sha256);
		expect(head?.displayName).toBe("dropper.exe");

		const fetched = await store.getSample(stored.sha256);
		expect(fetched).toEqual(bytes);

		await store.deleteSample(stored.sha256);
		expect(await store.headSample(stored.sha256)).toBeNull();
		await expect(store.getSample(stored.sha256)).rejects.toThrow(/missing/i);

		await expect(store.putSample({ bytes: new Uint8Array(0), remoteName: "empty.bin", now })).rejects.toThrow(/empty/i);
		await expect(
			store.putSample({
				bytes: new Uint8Array(MAX_STORED_SAMPLE_BYTES + 1),
				remoteName: "huge.bin",
				now,
			}),
		).rejects.toThrow(/limit/i);
	});
});

describe("D1 JSON overflow helper (packD1Json / unpackD1Json / extractR2OverflowHashes)", () => {
	test("keeps JSON <= 256 KiB inline and spills > 256 KiB (1.5 MiB) into BlobStore as $r2Ref", async () => {
		expect(D1_JSON_OVERFLOW_THRESHOLD_BYTES).toBe(256 * 1024);
		const blobs = new MemoryBlobStore();

		const small = { verdict: "phishing", urls: ["https://evil.example"] };
		const packedSmall = await packD1Json(small, blobs);
		expect(isR2JsonOverflowRef(packedSmall)).toBe(false);
		expect(packedSmall).toEqual(small);
		expect(await unpackD1Json(packedSmall, blobs)).toEqual(small);

		const largePayload = {
			kind: "analysis",
			transcript: "X".repeat(1_500_000),
			markers: [1, 2, 3],
		};
		const packedLarge = await packD1Json(largePayload, blobs);
		expect(isR2JsonOverflowRef(packedLarge)).toBe(true);
		if (!isR2JsonOverflowRef(packedLarge)) throw new Error("expected overflow ref");
		expect(packedLarge.bytes).toBeGreaterThan(1_500_000);

		const jsonString = JSON.stringify(packedLarge);
		expect(extractR2OverflowHashes(jsonString)).toEqual([packedLarge.$r2Ref]);
		expect(extractR2OverflowHashes(JSON.stringify(small))).toEqual([]);
		expect(extractR2OverflowHashes("not valid json")).toEqual([]);

		const hydrated = await unpackD1Json<typeof largePayload>(packedLarge, blobs);
		expect(hydrated).toEqual(largePayload);

		// Edge cases & negative guards
		expect(isR2JsonOverflowRef(null)).toBe(false);
		expect(isR2JsonOverflowRef([])).toBe(false);
		expect(isR2JsonOverflowRef({ $r2Ref: packedLarge.$r2Ref, bytes: -1 })).toBe(false);
		expect(isR2JsonOverflowRef({ $r2Ref: "not-a-sha", bytes: 10 })).toBe(false);
		expect(isR2JsonOverflowRef({ $r2Ref: packedLarge.$r2Ref, bytes: 10, extra: true })).toBe(false);
		expect(await packD1Json(undefined, blobs)).toBeUndefined();
		await expect(packD1Json(small, blobs, 0)).rejects.toThrow(RangeError);
		expect(extractR2OverflowHashes(null)).toEqual([]);
		expect(extractR2OverflowHashes(JSON.stringify({ nested: [packedLarge, { inner: packedLarge }] }))).toEqual([
			packedLarge.$r2Ref,
		]);
	});
});

interface FakeR2Entry {
	bytes: Uint8Array;
	httpMetadata?: R2HTTPMetadata;
	customMetadata?: Record<string, string>;
	uploaded: Date;
	httpEtag: string;
}

function createFakeR2Bucket(): { bucket: R2Bucket; entries: Map<string, FakeR2Entry> } {
	const entries = new Map<string, FakeR2Entry>();
	const toHead = (key: string, entry: FakeR2Entry) => ({
		key,
		size: entry.bytes.byteLength,
		httpMetadata: entry.httpMetadata,
		customMetadata: entry.customMetadata,
		uploaded: entry.uploaded,
		httpEtag: entry.httpEtag,
	});
	const bucket = {
		async head(key: string) {
			const entry = entries.get(key);
			return entry ? toHead(key, entry) : null;
		},
		async get(key: string) {
			const entry = entries.get(key);
			if (!entry) return null;
			const copy = new Uint8Array(entry.bytes.byteLength);
			copy.set(entry.bytes);
			return {
				...toHead(key, entry),
				body: new ReadableStream<Uint8Array>({
					start(controller) {
						controller.enqueue(copy);
						controller.close();
					},
				}),
				async arrayBuffer() {
					return copy.buffer.slice(copy.byteOffset, copy.byteOffset + copy.byteLength);
				},
			};
		},
		async put(key: string, value: Uint8Array, options?: R2PutOptions) {
			const copy = new Uint8Array(value.byteLength);
			copy.set(value);
			const entry: FakeR2Entry = {
				bytes: copy,
				httpMetadata: options?.httpMetadata as R2HTTPMetadata | undefined,
				customMetadata: options?.customMetadata,
				uploaded: new Date("2026-12-25T20:00:00.000Z"),
				httpEtag: `"etag-${key}"`,
			};
			entries.set(key, entry);
			return toHead(key, entry);
		},
		async delete(key: string) {
			entries.delete(key);
		},
		async list(options?: R2ListOptions) {
			const prefix = options?.prefix ?? "";
			const all = Array.from(entries.entries())
				.filter(([k]) => k.startsWith(prefix))
				.sort(([a], [b]) => a.localeCompare(b));
			const start = options?.cursor ? Number(options.cursor) : 0;
			const limit = options?.limit ?? 1000;
			const slice = all.slice(start, start + limit);
			const truncated = start + limit < all.length;
			return {
				objects: slice.map(([k, e]) => toHead(k, e)),
				truncated,
				cursor: truncated ? String(start + limit) : undefined,
			};
		},
	} as unknown as R2Bucket;
	return { bucket, entries };
}

describe("R2BlobStore and R2SampleStore unit contract", () => {
	test("R2BlobStore handles put, dedup, head, stream, verify, list pagination, and delete", async () => {
		const { bucket, entries } = createFakeR2Bucket();
		const store = new R2BlobStore(bucket);
		const bytes = new TextEncoder().encode("r2-unit-blob");

		const first = await store.putBlob(bytes, { contentType: "text/plain", customMetadata: { kind: "raw" } });
		expect(first.deduplicated).toBe(false);
		expect(first.size).toBe(bytes.byteLength);

		const second = await store.putBlob(bytes, { contentType: "text/plain" });
		expect(second.deduplicated).toBe(true);

		const head = await store.headBlob(first.sha256);
		expect(head?.size).toBe(bytes.byteLength);
		expect(head?.contentType).toBe("text/plain");
		expect(head?.customMetadata?.kind).toBe("raw");

		const streamObj = await store.getBlobStream(first.sha256);
		expect(streamObj?.etag).toBe(`"etag-${first.key}"`);
		expect(new Uint8Array(await new Response(streamObj!.body).arrayBuffer())).toEqual(bytes);

		expect(await store.getBlob(first.sha256, { verify: true })).toEqual(bytes);

		// Corrupt entry to test verify failure
		entries.get(first.key)!.bytes = new TextEncoder().encode("tampered-r2");
		await expect(store.getBlob(first.sha256, { verify: true })).rejects.toThrow(/integrity/i);

		const listed = await store.listBlobKeys({ limit: 1 });
		expect(listed.keys).toHaveLength(1);
		expect(listed.truncated).toBe(false);

		await store.deleteBlob(first.sha256);
		expect(await store.headBlob(first.sha256)).toBeNull();
		expect(await store.getBlobStream(first.sha256)).toBeNull();
		await expect(store.getBlob(first.sha256)).rejects.toThrow(/missing/i);
	});

	test("R2SampleStore encrypts, stores metadata, decrypts, verifies integrity, and deletes", async () => {
		const { bucket, entries } = createFakeR2Bucket();
		const store = new R2SampleStore(bucket);
		const sample = new TextEncoder().encode("r2-unit-sample-payload");
		const now = new Date("2026-12-25T20:00:00.000Z");

		const stored = await store.putSample({ bytes: sample, remoteName: "trojan.exe", now, retentionDays: 7 });
		expect(stored.displayName).toBe("trojan.exe");
		expect(stored.expiresAt.getTime()).toBe(now.getTime() + 7 * 86_400_000);

		const head = await store.headSample(stored.sha256);
		expect(head?.displayName).toBe("trojan.exe");
		expect(head?.sizeBytes).toBe(sample.byteLength);
		expect(head?.storedAt.getTime()).toBe(now.getTime());
		expect(head?.expiresAt.getTime()).toBe(stored.expiresAt.getTime());

		expect(await store.getSample(stored.sha256)).toEqual(sample);

		// Corrupt archive to test integrity failure
		entries.get(stored.key)!.bytes = new TextEncoder().encode("corrupt-zip");
		await expect(store.getSample(stored.sha256)).rejects.toThrow();

		await store.deleteSample(stored.sha256);
		expect(await store.headSample(stored.sha256)).toBeNull();
		await expect(store.getSample(stored.sha256)).rejects.toThrow(/missing/i);
	});
});
