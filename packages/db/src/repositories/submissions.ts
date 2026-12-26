import { generateId } from "@phishing/shared";
import { and, desc, eq, inArray, lt, sql } from "drizzle-orm";
import type { D1Db } from "../client";
import {
	type ReportedAs,
	type Submission,
	type SubmissionData,
	type SubmissionKind,
	type SubmissionStatus,
	type SubmissionVerdictOverride,
	submissions,
} from "../schema";
import { type BlobStore, packD1Json, type R2JsonOverflowRef, unpackD1Json } from "../storage";
import { chunkArray } from "../util";

export interface SubmissionTileRow {
	id: bigint;
	kind: SubmissionKind;
	status: SubmissionStatus;
	siteGroup: string | null;
	title: string | null;
	reportedAs: ReportedAs | null;
	createdAt: Date;
}

export function deriveSubmissionTitle(data: SubmissionData, dedupeKey: string): string {
	if (data.kind === "website" && data.website.url) {
		return data.website.url;
	}
	if (data.kind === "email" && typeof data.email?.subject === "string" && data.email.subject.trim().length > 0) {
		return data.email.subject.trim();
	}
	return dedupeKey;
}

export interface CreateSubmissionInput {
	id?: bigint;
	kind: SubmissionKind;
	source?: string | null;
	data: SubmissionData;
	dedupeKey: string;
	status?: SubmissionStatus;
	info?: string | null;
	reporterIp?: string | null;
	reporterCountry?: string | null;
	reporterHeaders?: Record<string, string> | null;
	siteGroup?: string | null;
	title?: string | null;
	reportedAs?: ReportedAs | null;
	createdAt?: Date;
}

export interface ListTilesOptions {
	limit?: number;
	status?: SubmissionStatus;
	kind?: SubmissionKind;
	siteGroup?: string;
}

export interface SubmissionsRepoDeps {
	db: D1Db;
	blobs: BlobStore;
}

export function createSubmissionsRepo({ db, blobs }: SubmissionsRepoDeps) {
	async function hydrateRow(row: Submission): Promise<Submission> {
		const data = await unpackD1Json<SubmissionData>(row.data as SubmissionData | R2JsonOverflowRef, blobs);
		return { ...row, data };
	}

	return {
		async create(input: CreateSubmissionInput): Promise<Submission> {
			const id = input.id ?? generateId();
			const now = input.createdAt ?? new Date();
			const title = input.title ?? deriveSubmissionTitle(input.data, input.dedupeKey);
			const packedData = (await packD1Json(input.data, blobs)) as SubmissionData;

			const [inserted] = await db
				.insert(submissions)
				.values({
					id,
					kind: input.kind,
					source: input.source ?? null,
					data: packedData,
					dedupeKey: input.dedupeKey,
					status: input.status ?? "running",
					info: input.info ?? null,
					reporterIp: input.reporterIp ?? null,
					reporterCountry: input.reporterCountry ?? null,
					reporterHeaders: input.reporterHeaders ?? null,
					siteGroup: input.siteGroup ?? null,
					title,
					reportedAs: input.reportedAs ?? null,
					createdAt: now,
					updatedAt: now,
				})
				.returning();

			if (!inserted) {
				throw new Error(`Failed to insert submission ${id.toString()}`);
			}
			return { ...inserted, data: input.data };
		},

		async get(id: bigint): Promise<Submission | undefined> {
			const [row] = await db.select().from(submissions).where(eq(submissions.id, id)).limit(1);
			if (!row) return undefined;
			return hydrateRow(row);
		},

		async getMany(ids: readonly bigint[]): Promise<Submission[]> {
			if (ids.length === 0) return [];
			const rows: Submission[] = [];
			for (const chunk of chunkArray(ids, 50)) {
				const part = await db.select().from(submissions).where(inArray(submissions.id, chunk));
				for (const row of part) {
					rows.push(await hydrateRow(row));
				}
			}
			return rows;
		},

		async findIdByDedupeKey(dedupeKey: string): Promise<bigint | undefined> {
			const [row] = await db
				.select({ id: submissions.id })
				.from(submissions)
				.where(eq(submissions.dedupeKey, dedupeKey))
				.limit(1);
			return row?.id;
		},

		async update(
			id: bigint,
			patch: {
				status?: SubmissionStatus;
				info?: string | null;
				data?: SubmissionData;
				siteGroup?: string | null;
				title?: string | null;
				reportedAs?: ReportedAs | null;
				verdictOverride?: SubmissionVerdictOverride | null;
			},
		): Promise<Submission | undefined> {
			const updateValues: Partial<typeof submissions.$inferInsert> = {
				updatedAt: new Date(),
			};
			if (patch.status !== undefined) updateValues.status = patch.status;
			if (patch.info !== undefined) updateValues.info = patch.info;
			if (patch.siteGroup !== undefined) updateValues.siteGroup = patch.siteGroup;
			if (patch.title !== undefined) updateValues.title = patch.title;
			if (patch.reportedAs !== undefined) updateValues.reportedAs = patch.reportedAs;
			if (patch.verdictOverride !== undefined) updateValues.verdictOverride = patch.verdictOverride;
			if (patch.data !== undefined) {
				updateValues.data = (await packD1Json(patch.data, blobs)) as SubmissionData;
			}

			const [updated] = await db.update(submissions).set(updateValues).where(eq(submissions.id, id)).returning();
			if (!updated) return undefined;
			return patch.data !== undefined ? { ...updated, data: patch.data } : hydrateRow(updated);
		},

		async listTiles(options: ListTilesOptions = {}): Promise<SubmissionTileRow[]> {
			const limit = Math.max(1, Math.min(options.limit ?? 50, 200));
			const conditions = [];
			if (options.status) conditions.push(eq(submissions.status, options.status));
			if (options.kind) conditions.push(eq(submissions.kind, options.kind));
			if (options.siteGroup) conditions.push(eq(submissions.siteGroup, options.siteGroup));

			const query = db
				.select({
					id: submissions.id,
					kind: submissions.kind,
					status: submissions.status,
					siteGroup: submissions.siteGroup,
					title: submissions.title,
					reportedAs: submissions.reportedAs,
					createdAt: submissions.createdAt,
				})
				.from(submissions);

			const filtered = conditions.length > 0 ? query.where(and(...conditions)) : query;
			return filtered.orderBy(desc(submissions.createdAt), desc(submissions.id)).limit(limit);
		},

		async countByStatus(): Promise<Record<SubmissionStatus, number>> {
			const counts: Record<SubmissionStatus, number> = {
				queued: 0,
				running: 0,
				failed: 0,
				reported: 0,
				invalid: 0,
				collected: 0,
				retracted: 0,
			};
			const rows = await db
				.select({
					status: submissions.status,
					count: sql<number>`count(*)`,
				})
				.from(submissions)
				.groupBy(submissions.status);
			for (const row of rows) {
				counts[row.status] = Number(row.count);
			}
			return counts;
		},

		async listSiteGroupCases(siteGroup: string, limit = 100): Promise<SubmissionTileRow[]> {
			return db
				.select({
					id: submissions.id,
					kind: submissions.kind,
					status: submissions.status,
					siteGroup: submissions.siteGroup,
					title: submissions.title,
					reportedAs: submissions.reportedAs,
					createdAt: submissions.createdAt,
				})
				.from(submissions)
				.where(eq(submissions.siteGroup, siteGroup))
				.orderBy(desc(submissions.createdAt), desc(submissions.id))
				.limit(limit);
		},

		async failRunningEmails(info: string, now: Date = new Date()): Promise<number> {
			const rows = await db
				.update(submissions)
				.set({ status: "failed", info, updatedAt: now })
				.where(and(eq(submissions.kind, "email"), eq(submissions.status, "running")))
				.returning({ id: submissions.id });
			return rows.length;
		},

		async failStaleQueuedEmails(cutoff: Date, info: string, now: Date = new Date()): Promise<number> {
			const rows = await db
				.update(submissions)
				.set({ status: "failed", info, updatedAt: now })
				.where(and(eq(submissions.kind, "email"), eq(submissions.status, "queued"), lt(submissions.updatedAt, cutoff)))
				.returning({ id: submissions.id });
			return rows.length;
		},

		async claimQueuedResume(id: bigint, now: Date = new Date()): Promise<boolean> {
			const rows = await db
				.update(submissions)
				.set({ status: "running", updatedAt: now })
				.where(and(eq(submissions.id, id), eq(submissions.status, "queued")))
				.returning({ id: submissions.id });
			return rows.length === 1;
		},
	};
}

export type SubmissionsRepo = ReturnType<typeof createSubmissionsRepo>;
