import { generateId } from "@phishing/shared";
import { and, desc, eq, inArray } from "drizzle-orm";
import type { D1Db } from "../client";
import {
	type MjpSession,
	type MjpSessionStatus,
	type MjpSubmission,
	type MjpSubmissionKind,
	type MjpSubmissionStatus,
	mjpSessions,
	mjpSubmissions,
} from "../schema";
import type { CasTransitionResult } from "./abuse";

export function createMjpRepo({ db }: { db: D1Db }) {
	return {
		async getSession(): Promise<MjpSession | undefined> {
			const [row] = await db.select().from(mjpSessions).where(eq(mjpSessions.id, 1)).limit(1);
			return row;
		},

		async saveSession(input: {
			jsessionId: string;
			xsrfToken: string;
			status: MjpSessionStatus;
			userDisplayName?: string | null;
			userSafeId?: string | null;
			inactivityTimeout?: number | null;
			absoluteTimeout?: number | null;
			lastError?: string | null;
			now?: Date;
		}): Promise<void> {
			const now = input.now ?? new Date();
			await db
				.insert(mjpSessions)
				.values({
					id: 1,
					jsessionId: input.jsessionId,
					xsrfToken: input.xsrfToken,
					status: input.status,
					userDisplayName: input.userDisplayName ?? null,
					userSafeId: input.userSafeId ?? null,
					inactivityTimeout: input.inactivityTimeout ?? null,
					absoluteTimeout: input.absoluteTimeout ?? null,
					lastError: input.lastError ?? null,
					updatedAt: now,
				})
				.onConflictDoUpdate({
					target: mjpSessions.id,
					set: {
						jsessionId: input.jsessionId,
						xsrfToken: input.xsrfToken,
						status: input.status,
						userDisplayName: input.userDisplayName ?? null,
						userSafeId: input.userSafeId ?? null,
						inactivityTimeout: input.inactivityTimeout ?? null,
						absoluteTimeout: input.absoluteTimeout ?? null,
						lastError: input.lastError ?? null,
						updatedAt: now,
					},
				});
		},

		async createSubmission(input: {
			id?: bigint;
			campaignId: bigint;
			authorityId: string;
			authorityName: string;
			readerSafeId?: string | null;
			kind: MjpSubmissionKind;
			subject: string;
			attachmentNames?: string[];
			memberKeys?: string[];
			siteCount?: number;
			now?: Date;
		}): Promise<MjpSubmission> {
			const now = input.now ?? new Date();
			const [row] = await db
				.insert(mjpSubmissions)
				.values({
					id: input.id ?? generateId(),
					campaignId: input.campaignId,
					authorityId: input.authorityId,
					authorityName: input.authorityName,
					readerSafeId: input.readerSafeId ?? null,
					kind: input.kind,
					subject: input.subject,
					status: "queued",
					attachmentNames: input.attachmentNames ?? [],
					memberKeys: input.memberKeys ?? [],
					siteCount: input.siteCount ?? 0,
					createdAt: now,
					updatedAt: now,
				})
				.returning();
			if (!row) throw new Error("Failed to insert mjp_submissions row.");
			return row;
		},

		async transitionSubmissionStatus(
			id: bigint,
			fromStatuses: readonly MjpSubmissionStatus[],
			toStatus: MjpSubmissionStatus,
			patch?: { messageUuid?: string | null; remoteStatus?: string | null; lastError?: string | null; now?: Date },
		): Promise<CasTransitionResult<MjpSubmissionStatus, MjpSubmission>> {
			const now = patch?.now ?? new Date();
			const rows = await db
				.update(mjpSubmissions)
				.set({
					status: toStatus,
					...(patch?.messageUuid !== undefined ? { messageUuid: patch.messageUuid } : {}),
					...(patch?.remoteStatus !== undefined ? { remoteStatus: patch.remoteStatus } : {}),
					...(patch?.lastError !== undefined ? { lastError: patch.lastError } : {}),
					...(toStatus === "sent" ? { sentAt: now } : {}),
					updatedAt: now,
				})
				.where(and(eq(mjpSubmissions.id, id), inArray(mjpSubmissions.status, [...fromStatuses])))
				.returning();
			if (rows.length === 1) {
				return { transitioned: true, row: rows[0]! };
			}
			const [current] = await db
				.select({ status: mjpSubmissions.status })
				.from(mjpSubmissions)
				.where(eq(mjpSubmissions.id, id))
				.limit(1);
			return { transitioned: false, currentStatus: current?.status ?? null };
		},

		async listForCampaign(campaignId: bigint): Promise<MjpSubmission[]> {
			return db
				.select()
				.from(mjpSubmissions)
				.where(eq(mjpSubmissions.campaignId, campaignId))
				.orderBy(desc(mjpSubmissions.createdAt));
		},
	};
}

export type MjpRepo = ReturnType<typeof createMjpRepo>;
