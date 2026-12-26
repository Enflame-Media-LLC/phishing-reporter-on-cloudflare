export const SHA256_HEX = /^[0-9a-f]{64}$/;

export function assertSha256Hex(sha256: string): string {
	if (!SHA256_HEX.test(sha256)) {
		throw new RangeError(`"${sha256}" is not a lowercase 64-character hex SHA-256 digest.`);
	}
	return sha256;
}

export async function sha256Hex(bytes: Uint8Array): Promise<string> {
	const copy = new Uint8Array(bytes.byteLength);
	copy.set(bytes);
	const digest = await crypto.subtle.digest("SHA-256", copy);
	const view = new Uint8Array(digest);
	let hex = "";
	for (const byte of view) {
		hex += byte.toString(16).padStart(2, "0");
	}
	return hex;
}

export function blobObjectKey(sha256: string): string {
	const clean = assertSha256Hex(sha256);
	return `blobs/${clean.slice(0, 2)}/${clean.slice(2, 4)}/${clean}`;
}

export interface PutBlobOptions {
	contentType?: string;
	customMetadata?: Record<string, string>;
}

export interface PutBlobResult {
	sha256: string;
	size: number;
	key: string;
	deduplicated: boolean;
}

export interface BlobHead {
	sha256: string;
	key: string;
	size: number;
	contentType?: string;
	uploaded: Date;
	customMetadata?: Record<string, string>;
}

export interface BlobStreamResult {
	body: ReadableStream<Uint8Array>;
	size: number;
	contentType?: string;
	etag?: string;
}

export interface ListBlobKeysOptions {
	prefix?: string;
	cursor?: string;
	limit?: number;
}

export interface ListBlobKeysResult {
	keys: Array<{ key: string; size: number; uploaded: Date }>;
	truncated: boolean;
	cursor?: string;
}

export interface BlobStore {
	putBlob(bytes: Uint8Array, options?: PutBlobOptions): Promise<PutBlobResult>;
	getBlob(sha256: string, options?: { verify?: boolean }): Promise<Uint8Array>;
	getBlobStream(sha256: string): Promise<BlobStreamResult | null>;
	headBlob(sha256: string): Promise<BlobHead | null>;
	deleteBlob(sha256: string): Promise<void>;
	listBlobKeys(options?: ListBlobKeysOptions): Promise<ListBlobKeysResult>;
}

export class R2BlobStore implements BlobStore {
	constructor(private readonly bucket: R2Bucket) {}

	async putBlob(bytes: Uint8Array, options?: PutBlobOptions): Promise<PutBlobResult> {
		const sha256 = await sha256Hex(bytes);
		const key = blobObjectKey(sha256);
		const existing = await this.bucket.head(key);
		if (existing && existing.size === bytes.byteLength && existing.customMetadata?.sha256 === sha256) {
			return { sha256, size: bytes.byteLength, key, deduplicated: true };
		}

		await this.bucket.put(key, bytes, {
			httpMetadata: options?.contentType ? { contentType: options.contentType } : undefined,
			customMetadata: {
				...options?.customMetadata,
				sha256,
			},
		});
		return { sha256, size: bytes.byteLength, key, deduplicated: false };
	}

	async getBlob(sha256: string, options?: { verify?: boolean }): Promise<Uint8Array> {
		const clean = assertSha256Hex(sha256);
		const key = blobObjectKey(clean);
		const obj = await this.bucket.get(key);
		if (!obj) {
			throw new Error(`Blob ${clean} is missing from R2 (${key}).`);
		}
		const bytes = new Uint8Array(await obj.arrayBuffer());
		if (options?.verify) {
			const actual = await sha256Hex(bytes);
			if (actual !== clean) {
				throw new Error(`Blob ${clean} failed integrity verification (actual SHA-256: ${actual}).`);
			}
		}
		return bytes;
	}

	async getBlobStream(sha256: string): Promise<BlobStreamResult | null> {
		const key = blobObjectKey(sha256);
		const obj = await this.bucket.get(key);
		if (!obj) return null;
		return {
			body: obj.body,
			size: obj.size,
			contentType: obj.httpMetadata?.contentType,
			etag: obj.httpEtag,
		};
	}

	async headBlob(sha256: string): Promise<BlobHead | null> {
		const clean = assertSha256Hex(sha256);
		const key = blobObjectKey(clean);
		const obj = await this.bucket.head(key);
		if (!obj) return null;
		return {
			sha256: clean,
			key,
			size: obj.size,
			contentType: obj.httpMetadata?.contentType,
			uploaded: obj.uploaded,
			customMetadata: obj.customMetadata,
		};
	}

	async deleteBlob(sha256: string): Promise<void> {
		const key = blobObjectKey(sha256);
		await this.bucket.delete(key);
	}

	async listBlobKeys(options?: ListBlobKeysOptions): Promise<ListBlobKeysResult> {
		const listed = await this.bucket.list({
			prefix: options?.prefix ?? "blobs/",
			cursor: options?.cursor,
			limit: options?.limit,
		});
		return {
			keys: listed.objects.map((item) => ({
				key: item.key,
				size: item.size,
				uploaded: item.uploaded,
			})),
			truncated: listed.truncated,
			cursor: listed.truncated ? listed.cursor : undefined,
		};
	}
}

interface MemoryBlobRecord {
	bytes: Uint8Array;
	sha256: string;
	key: string;
	contentType?: string;
	customMetadata?: Record<string, string>;
	uploaded: Date;
}

export class MemoryBlobStore implements BlobStore {
	private readonly records = new Map<string, MemoryBlobRecord>();

	async putBlob(bytes: Uint8Array, options?: PutBlobOptions): Promise<PutBlobResult> {
		const sha256 = await sha256Hex(bytes);
		const key = blobObjectKey(sha256);
		const existing = this.records.get(key);
		if (existing && existing.bytes.byteLength === bytes.byteLength && existing.sha256 === sha256) {
			return { sha256, size: bytes.byteLength, key, deduplicated: true };
		}
		const copy = new Uint8Array(bytes.byteLength);
		copy.set(bytes);
		this.records.set(key, {
			bytes: copy,
			sha256,
			key,
			contentType: options?.contentType,
			customMetadata: { ...options?.customMetadata, sha256 },
			uploaded: new Date(),
		});
		return { sha256, size: bytes.byteLength, key, deduplicated: false };
	}

	async getBlob(sha256: string, options?: { verify?: boolean }): Promise<Uint8Array> {
		const clean = assertSha256Hex(sha256);
		const key = blobObjectKey(clean);
		const record = this.records.get(key);
		if (!record) {
			throw new Error(`Blob ${clean} is missing from in-memory store (${key}).`);
		}
		const copy = new Uint8Array(record.bytes.byteLength);
		copy.set(record.bytes);
		if (options?.verify) {
			const actual = await sha256Hex(copy);
			if (actual !== clean) {
				throw new Error(`Blob ${clean} failed integrity verification (actual SHA-256: ${actual}).`);
			}
		}
		return copy;
	}

	async getBlobStream(sha256: string): Promise<BlobStreamResult | null> {
		const key = blobObjectKey(sha256);
		const record = this.records.get(key);
		if (!record) return null;
		const copy = new Uint8Array(record.bytes.byteLength);
		copy.set(record.bytes);
		const body = new ReadableStream<Uint8Array>({
			start(controller) {
				controller.enqueue(copy);
				controller.close();
			},
		});
		return {
			body,
			size: copy.byteLength,
			contentType: record.contentType,
		};
	}

	async headBlob(sha256: string): Promise<BlobHead | null> {
		const clean = assertSha256Hex(sha256);
		const key = blobObjectKey(clean);
		const record = this.records.get(key);
		if (!record) return null;
		return {
			sha256: clean,
			key,
			size: record.bytes.byteLength,
			contentType: record.contentType,
			uploaded: record.uploaded,
			customMetadata: record.customMetadata,
		};
	}

	async deleteBlob(sha256: string): Promise<void> {
		const key = blobObjectKey(sha256);
		this.records.delete(key);
	}

	async listBlobKeys(options?: ListBlobKeysOptions): Promise<ListBlobKeysResult> {
		const prefix = options?.prefix ?? "blobs/";
		const all = Array.from(this.records.values())
			.filter((record) => record.key.startsWith(prefix))
			.sort((a, b) => a.key.localeCompare(b.key));
		const start = options?.cursor ? Number(options.cursor) : 0;
		const limit = options?.limit ?? 1000;
		const page = all.slice(start, start + limit);
		const truncated = start + limit < all.length;
		return {
			keys: page.map((item) => ({
				key: item.key,
				size: item.bytes.byteLength,
				uploaded: item.uploaded,
			})),
			truncated,
			cursor: truncated ? String(start + limit) : undefined,
		};
	}

	/** Test helper to simulate bit-rot / corrupted object bytes. */
	corruptForTesting(sha256: string, replacement: Uint8Array): void {
		const key = blobObjectKey(sha256);
		const record = this.records.get(key);
		if (!record) throw new Error(`No blob at ${key} to corrupt.`);
		const copy = new Uint8Array(replacement.byteLength);
		copy.set(replacement);
		record.bytes = copy;
	}
}
