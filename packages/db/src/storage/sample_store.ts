import { configure, Uint8ArrayReader, Uint8ArrayWriter, ZipReader, ZipWriter } from "@zip.js/zip.js";
import { assertSha256Hex, sha256Hex } from "./blob_store";

configure({ useWebWorkers: false });

/** Largest malware sample kept in encrypted R2 storage; larger files are recorded by hash only. */
export const MAX_STORED_SAMPLE_BYTES = 100 * 1024 * 1024;

/** Industry-standard public archive password for malware sample repositories. */
export const SAMPLE_ARCHIVE_PASSWORD = "infected";

/** Fixed non-revealing entry name inside every encrypted sample ZIP. */
export const SAMPLE_ENTRY_NAME = "sample.bin";

export const DEFAULT_SAMPLE_RETENTION_DAYS = 30;

const MAX_PASSWORD_BYTES = 255;
const MS_PER_DAY = 86_400_000;

export function sampleObjectKey(sha256: string): string {
	const clean = assertSha256Hex(sha256);
	return `samples/${clean.slice(0, 2)}/${clean.slice(2, 4)}/${clean}.zip`;
}

export function sanitizeRemoteFilename(remoteName: string | undefined): string {
	if (!remoteName) return SAMPLE_ENTRY_NAME;
	const base = remoteName.split(/[/\\]/).pop()?.trim() ?? "";
	const safe = base.replace(/[^a-zA-Z0-9._-]/g, "_").replace(/^\.+/, "");
	return safe.length > 0 ? safe.slice(0, 128) : SAMPLE_ENTRY_NAME;
}

function assertArchivePassword(password: string): void {
	if (!password) {
		throw new Error("A protected archive requires a non-empty password.");
	}
	if (new TextEncoder().encode(password).byteLength > MAX_PASSWORD_BYTES) {
		throw new Error("A protected archive password exceeds 255 UTF-8 bytes.");
	}
}

export async function writeProtectedSampleArchive(
	bytes: Uint8Array,
	password: string = SAMPLE_ARCHIVE_PASSWORD,
): Promise<Uint8Array> {
	assertArchivePassword(password);
	if (bytes.byteLength === 0) {
		throw new Error("An empty download is not a valid sample.");
	}
	if (bytes.byteLength > MAX_STORED_SAMPLE_BYTES) {
		throw new Error("Sample exceeds the 100 MiB storage limit.");
	}
	const writer = new ZipWriter(new Uint8ArrayWriter());
	await writer.add(SAMPLE_ENTRY_NAME, new Uint8ArrayReader(bytes), {
		password,
		encryptionStrength: 3,
		zipCrypto: false,
	});
	return writer.close();
}

export async function readProtectedSampleArchive(
	archive: Uint8Array,
	password: string = SAMPLE_ARCHIVE_PASSWORD,
): Promise<{ entryName: string; data: Uint8Array }> {
	assertArchivePassword(password);
	const reader = new ZipReader(new Uint8ArrayReader(archive));
	try {
		const entries = await reader.getEntries();
		if (entries.length !== 1) {
			throw new Error("Protected sample archive must contain exactly one entry.");
		}
		const [entry] = entries;
		if (!entry || entry.directory || !("getData" in entry) || entry.filename !== SAMPLE_ENTRY_NAME || entry.zipCrypto) {
			throw new Error("Protected archive entry is not a valid AES-256 sample.");
		}
		const data = await entry.getData(new Uint8ArrayWriter(), { password });
		return { entryName: entry.filename, data };
	} catch (error) {
		if (error instanceof Error && error.message.startsWith("Protected ")) {
			throw error;
		}
		throw new Error("Protected archive could not be opened: wrong password or damaged archive.", {
			cause: error,
		});
	} finally {
		await reader.close();
	}
}

export interface PutSampleInput {
	bytes: Uint8Array;
	remoteName?: string;
	now?: Date;
	retentionDays?: number;
}

export interface StoredSampleMeta {
	sha256: string;
	sizeBytes: number;
	displayName: string;
	key: string;
	storedAt: Date;
	expiresAt: Date;
}

export interface SampleStore {
	putSample(input: PutSampleInput): Promise<StoredSampleMeta>;
	getSample(sha256: string): Promise<Uint8Array>;
	headSample(sha256: string): Promise<StoredSampleMeta | null>;
	deleteSample(sha256: string): Promise<void>;
}

async function buildVerifiedArchive(input: PutSampleInput): Promise<{
	meta: StoredSampleMeta;
	archive: Uint8Array;
}> {
	if (input.bytes.byteLength === 0) {
		throw new Error("An empty download is not a valid sample.");
	}
	if (input.bytes.byteLength > MAX_STORED_SAMPLE_BYTES) {
		throw new Error("Sample exceeds the 100 MiB storage limit and is not stored.");
	}

	const sha256 = await sha256Hex(input.bytes);
	const key = sampleObjectKey(sha256);
	const displayName = sanitizeRemoteFilename(input.remoteName);
	const storedAt = input.now ?? new Date();
	const retentionDays = input.retentionDays ?? DEFAULT_SAMPLE_RETENTION_DAYS;
	const expiresAt = new Date(storedAt.getTime() + retentionDays * MS_PER_DAY);

	const archive = await writeProtectedSampleArchive(input.bytes, SAMPLE_ARCHIVE_PASSWORD);
	const verified = await readProtectedSampleArchive(archive, SAMPLE_ARCHIVE_PASSWORD);
	const roundTripHash = await sha256Hex(verified.data);
	if (roundTripHash !== sha256) {
		throw new Error("Sample archive did not round-trip to the recorded SHA-256 digest.");
	}

	return {
		archive,
		meta: {
			sha256,
			sizeBytes: input.bytes.byteLength,
			displayName,
			key,
			storedAt,
			expiresAt,
		},
	};
}

export class R2SampleStore implements SampleStore {
	constructor(private readonly bucket: R2Bucket) {}

	async putSample(input: PutSampleInput): Promise<StoredSampleMeta> {
		const { archive, meta } = await buildVerifiedArchive(input);
		await this.bucket.put(meta.key, archive, {
			httpMetadata: { contentType: "application/zip" },
			customMetadata: {
				sha256: meta.sha256,
				sizeBytes: String(meta.sizeBytes),
				displayName: meta.displayName,
				storedAt: meta.storedAt.toISOString(),
				expiresAt: meta.expiresAt.toISOString(),
			},
		});
		return meta;
	}

	async getSample(sha256: string): Promise<Uint8Array> {
		const clean = assertSha256Hex(sha256);
		const key = sampleObjectKey(clean);
		const obj = await this.bucket.get(key);
		if (!obj) {
			throw new Error(`Sample ${clean} is missing from R2 (${key}).`);
		}
		const archive = new Uint8Array(await obj.arrayBuffer());
		const opened = await readProtectedSampleArchive(archive, SAMPLE_ARCHIVE_PASSWORD);
		const actual = await sha256Hex(opened.data);
		if (actual !== clean) {
			throw new Error(`Sample ${clean} failed integrity verification after decryption.`);
		}
		return opened.data;
	}

	async headSample(sha256: string): Promise<StoredSampleMeta | null> {
		const clean = assertSha256Hex(sha256);
		const key = sampleObjectKey(clean);
		const obj = await this.bucket.head(key);
		if (!obj) return null;
		const md = obj.customMetadata ?? {};
		return {
			sha256: clean,
			sizeBytes: Number(md.sizeBytes ?? obj.size),
			displayName: md.displayName ?? SAMPLE_ENTRY_NAME,
			key,
			storedAt: md.storedAt ? new Date(md.storedAt) : obj.uploaded,
			expiresAt: md.expiresAt
				? new Date(md.expiresAt)
				: new Date(obj.uploaded.getTime() + DEFAULT_SAMPLE_RETENTION_DAYS * MS_PER_DAY),
		};
	}

	async deleteSample(sha256: string): Promise<void> {
		const key = sampleObjectKey(sha256);
		await this.bucket.delete(key);
	}
}

export class MemorySampleStore implements SampleStore {
	private readonly records = new Map<string, { meta: StoredSampleMeta; archive: Uint8Array }>();

	async putSample(input: PutSampleInput): Promise<StoredSampleMeta> {
		const { archive, meta } = await buildVerifiedArchive(input);
		const copy = new Uint8Array(archive.byteLength);
		copy.set(archive);
		this.records.set(meta.key, { meta, archive: copy });
		return meta;
	}

	async getSample(sha256: string): Promise<Uint8Array> {
		const clean = assertSha256Hex(sha256);
		const key = sampleObjectKey(clean);
		const record = this.records.get(key);
		if (!record) {
			throw new Error(`Sample ${clean} is missing from in-memory sample store (${key}).`);
		}
		const opened = await readProtectedSampleArchive(record.archive, SAMPLE_ARCHIVE_PASSWORD);
		const actual = await sha256Hex(opened.data);
		if (actual !== clean) {
			throw new Error(`Sample ${clean} failed integrity verification after decryption.`);
		}
		return opened.data;
	}

	async headSample(sha256: string): Promise<StoredSampleMeta | null> {
		const key = sampleObjectKey(sha256);
		return this.records.get(key)?.meta ?? null;
	}

	async deleteSample(sha256: string): Promise<void> {
		const key = sampleObjectKey(sha256);
		this.records.delete(key);
	}
}
