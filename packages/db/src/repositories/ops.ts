import { eq, sql } from "drizzle-orm";
import type { D1Db } from "../client";
import { type CtLogCursor, ctLogCursors, errorReportDedupe } from "../schema";

export interface UpsertCtCursorInput {
	logUrl: string;
	treeSize: number;
	lastEntryIndex: number;
	sthTimestamp?: Date | null;
	now?: Date;
}

export interface RecordErrorOccurrenceInput {
	fingerprint: string;
	message: string;
	cooldownMs: number;
	issueNumber?: number | null;
	now?: Date;
}

export interface RecordErrorOccurrenceResult {
	shouldReport: boolean;
	occurrenceCount: number;
	issueNumber: number | null;
}

export function createOpsRepo({ db }: { db: D1Db }) {
	return {
		async getCtCursor(logUrl: string): Promise<CtLogCursor | undefined> {
			const [row] = await db.select().from(ctLogCursors).where(eq(ctLogCursors.logUrl, logUrl)).limit(1);
			return row;
		},

		async upsertCtCursor(input: UpsertCtCursorInput): Promise<void> {
			const now = input.now ?? new Date();
			await db
				.insert(ctLogCursors)
				.values({
					logUrl: input.logUrl,
					treeSize: input.treeSize,
					lastEntryIndex: input.lastEntryIndex,
					sthTimestamp: input.sthTimestamp ?? null,
					updatedAt: now,
				})
				.onConflictDoUpdate({
					target: ctLogCursors.logUrl,
					set: {
						treeSize: input.treeSize,
						lastEntryIndex: input.lastEntryIndex,
						sthTimestamp: input.sthTimestamp ?? null,
						updatedAt: now,
					},
				});
		},

		async listCtCursors(): Promise<CtLogCursor[]> {
			return db.select().from(ctLogCursors);
		},

		async recordErrorOccurrence(input: RecordErrorOccurrenceInput): Promise<RecordErrorOccurrenceResult> {
			const now = input.now ?? new Date();
			const [existing] = await db
				.select()
				.from(errorReportDedupe)
				.where(eq(errorReportDedupe.fingerprint, input.fingerprint))
				.limit(1);

			if (!existing) {
				await db.insert(errorReportDedupe).values({
					fingerprint: input.fingerprint,
					issueNumber: input.issueNumber ?? null,
					lastReportedAt: now,
					occurrenceCount: 1,
					lastMessage: input.message,
					updatedAt: now,
				});
				return { shouldReport: true, occurrenceCount: 1, issueNumber: input.issueNumber ?? null };
			}

			const elapsedMs = now.getTime() - existing.lastReportedAt.getTime();
			const shouldReport = elapsedMs >= input.cooldownMs;
			const nextCount = existing.occurrenceCount + 1;
			await db
				.update(errorReportDedupe)
				.set({
					occurrenceCount: sql`${errorReportDedupe.occurrenceCount} + 1`,
					lastMessage: input.message,
					...(shouldReport ? { lastReportedAt: now } : {}),
					...(input.issueNumber !== undefined ? { issueNumber: input.issueNumber } : {}),
					updatedAt: now,
				})
				.where(eq(errorReportDedupe.fingerprint, input.fingerprint));

			return {
				shouldReport,
				occurrenceCount: nextCount,
				issueNumber: input.issueNumber ?? existing.issueNumber,
			};
		},
	};
}

export type OpsRepo = ReturnType<typeof createOpsRepo>;
