import { and, eq, isNull, lte, or } from "drizzle-orm";
import type { D1Db } from "../client";
import { type Favicon, favicons } from "../schema";

export function createFaviconRepo({ db }: { db: D1Db }) {
	return {
		async get(domain: string): Promise<Favicon | undefined> {
			const [row] = await db.select().from(favicons).where(eq(favicons.domain, domain.toLowerCase())).limit(1);
			return row;
		},

		async enqueueRefresh(domain: string, now: Date = new Date()): Promise<void> {
			await db
				.insert(favicons)
				.values({
					domain: domain.toLowerCase(),
					status: "pending",
					checkAt: now,
					createdAt: now,
				})
				.onConflictDoNothing({ target: favicons.domain });
		},

		/** Atomically claims a due favicon refresh via guarded `WHERE` CAS. */
		async claimDue(domain: string, now: Date, leaseMs: number): Promise<boolean> {
			const leaseUntil = new Date(now.getTime() + leaseMs);
			const rows = await db
				.update(favicons)
				.set({ claimedUntil: leaseUntil })
				.where(
					and(
						eq(favicons.domain, domain.toLowerCase()),
						lte(favicons.checkAt, now),
						or(isNull(favicons.claimedUntil), lte(favicons.claimedUntil, now)),
					),
				)
				.returning({ domain: favicons.domain });
			return rows.length === 1;
		},

		async saveFound(params: {
			domain: string;
			png: Uint8Array;
			version: string;
			source?: Record<string, unknown>;
			nextCheckAt: Date;
			now?: Date;
		}): Promise<void> {
			const now = params.now ?? new Date();
			await db
				.insert(favicons)
				.values({
					domain: params.domain.toLowerCase(),
					status: "found",
					png: params.png,
					version: params.version,
					source: params.source ?? null,
					fetchedAt: now,
					checkAt: params.nextCheckAt,
					claimedUntil: null,
					createdAt: now,
				})
				.onConflictDoUpdate({
					target: favicons.domain,
					set: {
						status: "found",
						png: params.png,
						version: params.version,
						source: params.source ?? null,
						failure: null,
						reason: null,
						fetchedAt: now,
						checkAt: params.nextCheckAt,
						claimedUntil: null,
					},
				});
		},
	};
}

export type FaviconRepo = ReturnType<typeof createFaviconRepo>;
