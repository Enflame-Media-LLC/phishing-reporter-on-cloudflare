import { generateId } from "@phishing/shared";
import { eq } from "drizzle-orm";
import type { D1Db } from "../client";
import {
	type BrandActor,
	type BrandChannel,
	type BrandConfidence,
	type BrandOwnerRow,
	brandOwnerChanges,
	brandOwnerDomains,
	brandOwners,
	type TransferBasis,
} from "../schema";

export interface UpsertBrandOwnerInput {
	id: string;
	name: string;
	domainPattern?: string | null;
	domains: string[];
	channel: BrandChannel;
	confidence: BrandConfidence;
	source: string;
	quote: string;
	actor: BrandActor;
	reason: string;
	transferBasis?: TransferBasis | null;
	enabled?: boolean;
	now?: Date;
}

export function createBrandReportRepo({ db }: { db: D1Db }) {
	return {
		async upsertOwner(input: UpsertBrandOwnerInput): Promise<void> {
			const now = input.now ?? new Date();
			const [before] = await db.select().from(brandOwners).where(eq(brandOwners.id, input.id)).limit(1);
			const afterRecord = {
				id: input.id,
				name: input.name,
				domainPattern: input.domainPattern ?? null,
				channel: input.channel,
				confidence: input.confidence,
				source: input.source,
				quote: input.quote,
				checkedAt: now,
				addedBy: input.actor,
				transferBasis: input.transferBasis ?? null,
				enabled: input.enabled ?? true,
				createdAt: before?.createdAt ?? now,
				updatedAt: now,
			};

			const ownerUpsert = db
				.insert(brandOwners)
				.values(afterRecord)
				.onConflictDoUpdate({
					target: brandOwners.id,
					set: {
						name: afterRecord.name,
						domainPattern: afterRecord.domainPattern,
						channel: afterRecord.channel,
						confidence: afterRecord.confidence,
						source: afterRecord.source,
						quote: afterRecord.quote,
						checkedAt: now,
						transferBasis: afterRecord.transferBasis,
						enabled: afterRecord.enabled,
						updatedAt: now,
					},
				});

			const deleteOldDomains = db.delete(brandOwnerDomains).where(eq(brandOwnerDomains.ownerId, input.id));
			const changeInsert = db.insert(brandOwnerChanges).values({
				id: generateId(),
				ownerId: input.id,
				actor: input.actor,
				reason: input.reason,
				before: before ? (before as unknown as Record<string, unknown>) : null,
				after: afterRecord as unknown as Record<string, unknown>,
				createdAt: now,
			});

			if (input.domains.length > 0) {
				const insertDomains = db
					.insert(brandOwnerDomains)
					.values(input.domains.map((domain) => ({ domain: domain.toLowerCase(), ownerId: input.id })))
					.onConflictDoUpdate({
						target: brandOwnerDomains.domain,
						set: { ownerId: input.id },
					});
				await db.batch([ownerUpsert, deleteOldDomains, insertDomains, changeInsert]);
				return;
			}

			await db.batch([ownerUpsert, deleteOldDomains, changeInsert]);
		},

		async findOwnerByDomain(domain: string): Promise<BrandOwnerRow | undefined> {
			const [mapping] = await db
				.select({ ownerId: brandOwnerDomains.ownerId })
				.from(brandOwnerDomains)
				.where(eq(brandOwnerDomains.domain, domain.toLowerCase()))
				.limit(1);
			if (!mapping) return undefined;
			const [owner] = await db.select().from(brandOwners).where(eq(brandOwners.id, mapping.ownerId)).limit(1);
			return owner?.enabled ? owner : undefined;
		},

		async listEnabledOwners(): Promise<BrandOwnerRow[]> {
			return db.select().from(brandOwners).where(eq(brandOwners.enabled, true));
		},
	};
}

export type BrandReportRepo = ReturnType<typeof createBrandReportRepo>;
