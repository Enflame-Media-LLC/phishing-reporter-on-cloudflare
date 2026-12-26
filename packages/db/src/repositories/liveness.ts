import { generateId } from "@phishing/shared";
import { desc, eq } from "drizzle-orm";
import type { D1Db } from "../client";
import { type SiteCheck, type SiteCheckState, siteChecks } from "../schema";

export interface RecordSiteCheckInput {
	id?: bigint;
	reportId: bigint;
	targetId: bigint;
	url: string;
	state: SiteCheckState;
	httpStatus?: number | null;
	finalUrl?: string | null;
	resolvedAddresses?: string[];
	hosting?: Record<string, unknown> | null;
	domainStatuses?: string[];
	pageFingerprints?: Record<string, unknown> | null;
	detail?: string | null;
	checkedAt?: Date;
}

export function createLivenessRepo({ db }: { db: D1Db }) {
	return {
		async recordCheck(input: RecordSiteCheckInput): Promise<SiteCheck> {
			const [row] = await db
				.insert(siteChecks)
				.values({
					id: input.id ?? generateId(),
					reportId: input.reportId,
					targetId: input.targetId,
					url: input.url,
					state: input.state,
					httpStatus: input.httpStatus ?? null,
					finalUrl: input.finalUrl ?? null,
					resolvedAddresses: input.resolvedAddresses ?? [],
					hosting: input.hosting ?? null,
					domainStatuses: input.domainStatuses ?? [],
					pageFingerprints: input.pageFingerprints ?? null,
					detail: input.detail ?? null,
					checkedAt: input.checkedAt ?? new Date(),
				})
				.returning();
			if (!row) throw new Error("Failed to insert site_checks row.");
			return row;
		},

		async listChecksForTarget(targetId: bigint, limit = 50): Promise<SiteCheck[]> {
			return db
				.select()
				.from(siteChecks)
				.where(eq(siteChecks.targetId, targetId))
				.orderBy(desc(siteChecks.checkedAt))
				.limit(Math.max(1, Math.min(limit, 200)));
		},

		async listChecksForReport(reportId: bigint, limit = 100): Promise<SiteCheck[]> {
			return db
				.select()
				.from(siteChecks)
				.where(eq(siteChecks.reportId, reportId))
				.orderBy(desc(siteChecks.checkedAt))
				.limit(Math.max(1, Math.min(limit, 200)));
		},
	};
}

export type LivenessRepo = ReturnType<typeof createLivenessRepo>;
