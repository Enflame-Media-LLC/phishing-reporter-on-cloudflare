import { type BlobStore, SHA256_HEX } from "./blob_store";

/**
 * Runtime spillover threshold for D1 JSON columns (`analysis_runs`, `submissions`,
 * `abuse_reports`, `abuse_provider_runs`, `jobs`). Keeps every row safely below
 * Cloudflare D1's hard 1 MB row/value limit.
 */
export const D1_JSON_OVERFLOW_THRESHOLD_BYTES = 256 * 1024;

export interface R2JsonOverflowRef {
	$r2Ref: string;
	bytes: number;
}

export function isR2JsonOverflowRef(value: unknown): value is R2JsonOverflowRef {
	if (typeof value !== "object" || value === null || Array.isArray(value)) {
		return false;
	}
	const record = value as Record<string, unknown>;
	const keys = Object.keys(record);
	if (keys.length !== 2) return false;
	return (
		typeof record.$r2Ref === "string" &&
		SHA256_HEX.test(record.$r2Ref) &&
		typeof record.bytes === "number" &&
		Number.isSafeInteger(record.bytes) &&
		record.bytes >= 0
	);
}

/**
 * Serializes `value` and spills it to `blobs` as an `{ $r2Ref, bytes }` pointer
 * whenever its UTF-8 JSON encoding exceeds `thresholdBytes`.
 */
export async function packD1Json<T>(
	value: T,
	blobs: BlobStore,
	thresholdBytes: number = D1_JSON_OVERFLOW_THRESHOLD_BYTES,
): Promise<T | R2JsonOverflowRef> {
	if (!Number.isSafeInteger(thresholdBytes) || thresholdBytes < 1) {
		throw new RangeError(`thresholdBytes must be a positive safe integer, received: ${thresholdBytes}`);
	}
	const serialized = JSON.stringify(value);
	if (serialized === undefined) return value;
	const encoded = new TextEncoder().encode(serialized);
	if (encoded.byteLength <= thresholdBytes) {
		return value;
	}
	const stored = await blobs.putBlob(encoded, { contentType: "application/json" });
	return {
		$r2Ref: stored.sha256,
		bytes: encoded.byteLength,
	};
}

/**
 * Hydrates a D1 JSON value back into its original object, transparently fetching
 * and verifying the R2 blob if `raw` is an `$r2Ref` pointer.
 */
export async function unpackD1Json<T>(raw: T | R2JsonOverflowRef, blobs: BlobStore): Promise<T> {
	if (!isR2JsonOverflowRef(raw)) {
		return raw;
	}
	const bytes = await blobs.getBlob(raw.$r2Ref, { verify: true });
	const text = new TextDecoder().decode(bytes);
	return JSON.parse(text) as T;
}

/**
 * Extracts all active `$r2Ref` SHA-256 blob hashes from a D1 JSON string so
 * orphan blob sweeps never purge referenced overflow payloads.
 */
export function extractR2OverflowHashes(jsonText: string | null | undefined): string[] {
	if (!jsonText || !jsonText.includes("$r2Ref")) {
		return [];
	}
	let parsed: unknown;
	try {
		parsed = JSON.parse(jsonText);
	} catch {
		return [];
	}

	const hashes = new Set<string>();
	const visit = (node: unknown): void => {
		if (isR2JsonOverflowRef(node)) {
			hashes.add(node.$r2Ref);
			return;
		}
		if (Array.isArray(node)) {
			for (const item of node) visit(item);
			return;
		}
		if (typeof node === "object" && node !== null) {
			for (const val of Object.values(node as Record<string, unknown>)) {
				visit(val);
			}
		}
	};

	visit(parsed);
	return Array.from(hashes);
}
