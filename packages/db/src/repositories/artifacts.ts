import { generateId } from "@phishing/shared";
import { and, asc, eq, inArray } from "drizzle-orm";
import type { D1Db } from "../client";
import { type ArtifactRecord, artifacts } from "../schema";
import type { BlobStore, BlobStreamResult } from "../storage";
import { chunkArray } from "../util";

export interface SaveArtifactInput {
	id?: bigint;
	submissionId?: bigint | null;
	name?: string | null;
	kind: string;
	mimeType?: string | null;
	archivedAt?: Date | null;
	bytes: Uint8Array;
	createdAt?: Date;
}

export interface ArtifactsRepoDeps {
	db: D1Db;
	blobs: BlobStore;
}

export function createArtifactsRepo({ db, blobs }: ArtifactsRepoDeps) {
	return {
		/** Writes bytes to R2 BEFORE inserting the D1 row so no row ever points to a missing blob. */
		async saveBytes(input: SaveArtifactInput): Promise<ArtifactRecord> {
			const stored = await blobs.putBlob(input.bytes, {
				contentType: input.mimeType ?? undefined,
			});
			const id = input.id ?? generateId();
			const [row] = await db
				.insert(artifacts)
				.values({
					id,
					submissionId: input.submissionId ?? null,
					name: input.name ?? null,
					kind: input.kind,
					mimeType: input.mimeType ?? null,
					archivedAt: input.archivedAt ?? null,
					sha256: stored.sha256,
					size: stored.size,
					createdAt: input.createdAt ?? new Date(),
				})
				.returning();
			if (!row) {
				throw new Error(`Failed to insert artifact ${id.toString()}`);
			}
			return row;
		},

		async get(id: bigint): Promise<ArtifactRecord | undefined> {
			const [row] = await db.select().from(artifacts).where(eq(artifacts.id, id)).limit(1);
			return row;
		},

		async getMany(ids: readonly bigint[]): Promise<ArtifactRecord[]> {
			if (ids.length === 0) return [];
			const rows: ArtifactRecord[] = [];
			for (const chunk of chunkArray(ids, 50)) {
				const part = await db.select().from(artifacts).where(inArray(artifacts.id, chunk));
				rows.push(...part);
			}
			return rows;
		},

		async listForSubmission(submissionId: bigint, kind?: string): Promise<ArtifactRecord[]> {
			const condition = kind
				? and(eq(artifacts.submissionId, submissionId), eq(artifacts.kind, kind))
				: eq(artifacts.submissionId, submissionId);
			return db.select().from(artifacts).where(condition).orderBy(asc(artifacts.createdAt));
		},

		async readBytes(id: bigint, options?: { verify?: boolean }): Promise<Uint8Array | null> {
			const record = await this.get(id);
			if (!record) return null;
			return blobs.getBlob(record.sha256, options);
		},

		async readStream(id: bigint): Promise<{ record: ArtifactRecord; stream: BlobStreamResult } | null> {
			const record = await this.get(id);
			if (!record) return null;
			const stream = await blobs.getBlobStream(record.sha256);
			if (!stream) return null;
			return { record, stream };
		},
	};
}

export type ArtifactsRepo = ReturnType<typeof createArtifactsRepo>;
