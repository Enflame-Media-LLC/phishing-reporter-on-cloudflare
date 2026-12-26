import { generateId } from "@phishing/shared";
import { asc, desc, eq } from "drizzle-orm";
import type { D1Db } from "../client";
import type { DistributedLock } from "../locks";
import {
	type Campaign,
	type CampaignIndicator,
	type CampaignIndicatorKind,
	type CampaignMember,
	campaignIndicators,
	campaignMembers,
	campaigns,
} from "../schema";

export function createCampaignRepo({ db, locks }: { db: D1Db; locks: DistributedLock }) {
	return {
		locks,

		async createCampaign(input: {
			id?: bigint;
			title?: string | null;
			summary?: string | null;
			now?: Date;
		}): Promise<Campaign> {
			const now = input.now ?? new Date();
			const [row] = await db
				.insert(campaigns)
				.values({
					id: input.id ?? generateId(),
					title: input.title ?? null,
					summary: input.summary ?? null,
					createdAt: now,
					updatedAt: now,
				})
				.returning();
			if (!row) throw new Error("Failed to create campaign.");
			return row;
		},

		async getCampaign(id: bigint): Promise<Campaign | undefined> {
			const [row] = await db.select().from(campaigns).where(eq(campaigns.id, id)).limit(1);
			return row;
		},

		async listCampaigns(limit = 50): Promise<Campaign[]> {
			return db
				.select()
				.from(campaigns)
				.orderBy(desc(campaigns.createdAt), desc(campaigns.id))
				.limit(Math.max(1, Math.min(limit, 200)));
		},

		async addMember(input: { campaignId: bigint; submissionId: bigint; reportId: bigint; now?: Date }): Promise<void> {
			const now = input.now ?? new Date();
			await db.batch([
				db
					.insert(campaignMembers)
					.values({
						campaignId: input.campaignId,
						submissionId: input.submissionId,
						reportId: input.reportId,
						joinedAt: now,
					})
					.onConflictDoUpdate({
						target: [campaignMembers.submissionId, campaignMembers.reportId],
						set: { campaignId: input.campaignId },
					}),
				db.update(campaigns).set({ updatedAt: now }).where(eq(campaigns.id, input.campaignId)),
			]);
		},

		async listMembers(campaignId: bigint): Promise<CampaignMember[]> {
			return db
				.select()
				.from(campaignMembers)
				.where(eq(campaignMembers.campaignId, campaignId))
				.orderBy(asc(campaignMembers.joinedAt));
		},

		async recordIndicator(input: {
			submissionId: bigint;
			reportId: bigint;
			kind: CampaignIndicatorKind;
			value: string;
			links: boolean;
			evidence: Record<string, unknown>;
			now?: Date;
		}): Promise<CampaignIndicator | undefined> {
			const [row] = await db
				.insert(campaignIndicators)
				.values({
					id: generateId(),
					submissionId: input.submissionId,
					reportId: input.reportId,
					kind: input.kind,
					value: input.value,
					links: input.links,
					evidence: input.evidence,
					createdAt: input.now ?? new Date(),
				})
				.onConflictDoNothing({
					target: [
						campaignIndicators.submissionId,
						campaignIndicators.reportId,
						campaignIndicators.kind,
						campaignIndicators.value,
					],
				})
				.returning();
			return row;
		},

		async mergeCampaigns(sourceId: bigint, targetId: bigint, now: Date = new Date()): Promise<void> {
			await db.batch([
				db.update(campaignMembers).set({ campaignId: targetId }).where(eq(campaignMembers.campaignId, sourceId)),
				db.update(campaigns).set({ mergedInto: targetId, updatedAt: now }).where(eq(campaigns.id, sourceId)),
				db.update(campaigns).set({ updatedAt: now }).where(eq(campaigns.id, targetId)),
			]);
		},
	};
}

export type CampaignRepo = ReturnType<typeof createCampaignRepo>;
