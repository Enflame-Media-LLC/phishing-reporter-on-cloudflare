import { generateId } from "@phishing/shared";
import { and, eq, sql } from "drizzle-orm";
import type { D1Db } from "../client";
import { type MailIngest, type MailIngestRoute, mailIngest } from "../schema";

export interface ClaimIngestKeyInput {
	mailbox: string;
	ingestKey: string;
	messageId?: string | null;
	route: MailIngestRoute;
	reason?: string | null;
	terminal?: boolean;
	now?: Date;
}

export interface ClaimIngestKeyResult {
	claimed: boolean;
	id?: bigint;
}

export function createMailIngestRepo({ db }: { db: D1Db }) {
	return {
		/**
		 * Atomically claims a Cloudflare Email Routing `ingestKey` using
		 * `ON CONFLICT DO NOTHING RETURNING id` so duplicate deliveries never double-ingest.
		 */
		async claimIngestKey(input: ClaimIngestKeyInput): Promise<ClaimIngestKeyResult> {
			const id = generateId();
			const now = input.now ?? new Date();
			const rows = await db
				.insert(mailIngest)
				.values({
					id,
					mailbox: input.mailbox,
					ingestKey: input.ingestKey,
					messageId: input.messageId ?? null,
					route: input.route,
					reason: input.reason ?? null,
					attempts: 1,
					terminal: input.terminal ?? true,
					processedAt: now,
					createdAt: now,
					updatedAt: now,
				})
				.onConflictDoNothing({ target: mailIngest.ingestKey })
				.returning({ id: mailIngest.id });

			if (rows.length === 1) {
				return { claimed: true, id: rows[0]!.id };
			}
			return { claimed: false };
		},

		async getByIngestKey(ingestKey: string): Promise<MailIngest | undefined> {
			const [row] = await db.select().from(mailIngest).where(eq(mailIngest.ingestKey, ingestKey)).limit(1);
			return row;
		},

		async updateDisposition(
			ingestKey: string,
			patch: { route: MailIngestRoute; reason?: string | null; terminal?: boolean; now?: Date },
		): Promise<void> {
			const now = patch.now ?? new Date();
			await db
				.update(mailIngest)
				.set({
					route: patch.route,
					reason: patch.reason ?? null,
					terminal: patch.terminal ?? true,
					attempts: sql`${mailIngest.attempts} + 1`,
					processedAt: now,
					updatedAt: now,
				})
				.where(eq(mailIngest.ingestKey, ingestKey));
		},

		async reopenIgnored(ingestKey: string, now: Date = new Date()): Promise<boolean> {
			const rows = await db
				.update(mailIngest)
				.set({ terminal: false, updatedAt: now })
				.where(and(eq(mailIngest.ingestKey, ingestKey), eq(mailIngest.route, "ignored")))
				.returning({ id: mailIngest.id });
			return rows.length === 1;
		},
	};
}

export type MailIngestRepo = ReturnType<typeof createMailIngestRepo>;
