import { createRoute, OpenAPIHono, z } from "@hono/zod-openapi";
import {
	brandChannelDiscoveries,
	brandOwnerDomains,
	brandOwners,
	type BrandChannel,
	type BrandConfidence,
	type TransferBasis,
} from "@phishing/db";
import { generateId, tierForJobType } from "@phishing/shared";
import { eq } from "drizzle-orm";
import type { ApiAppEnv } from "../../types";
import { ErrorResponseSchema } from "../schemas";

const BrandChannelSchema = z.discriminatedUnion("kind", [
	z.object({ kind: z.literal("email"), address: z.string().email() }),
	z.object({ kind: z.literal("form"), url: z.string().url(), maxUrls: z.number().int().positive().optional() }),
	z.object({ kind: z.literal("none"), advice: z.string().min(1) }),
]);

const BrandOwnerSchema = z
	.object({
		id: z.string(),
		name: z.string(),
		domainPattern: z.string().nullable(),
		domains: z.array(z.string()),
		channel: BrandChannelSchema,
		confidence: z.enum(["verified", "reported"]),
		source: z.string(),
		quote: z.string(),
		transferBasis: z.enum(["eu", "adequacy", "dpf", "49_1_d"]).nullable(),
		enabled: z.boolean(),
		updatedAt: z.string(),
	})
	.openapi("OperatorBrandOwner");

const CreateBrandBodySchema = z
	.object({
		id: z.string().min(1).max(80),
		name: z.string().min(1).max(160),
		domainPattern: z.string().max(255).nullable().optional(),
		domains: z.array(z.string().min(3).max(253)).default([]),
		channel: BrandChannelSchema,
		confidence: z.enum(["verified", "reported"]).default("verified"),
		source: z.string().min(1).max(500),
		quote: z.string().min(1).max(2000),
		reason: z.string().min(1).max(500).default("Operator update"),
		transferBasis: z.enum(["eu", "adequacy", "dpf", "49_1_d"]).nullable().optional(),
		enabled: z.boolean().default(true),
	})
	.openapi("CreateOperatorBrandRequest");

const PatchBrandBodySchema = CreateBrandBodySchema.omit({ id: true }).partial().openapi("PatchOperatorBrandRequest");

const DiscoverBrandBodySchema = z
	.object({
		domain: z.string().min(3).max(253),
		brandName: z.string().min(1).max(160),
		officialUrl: z.string().url().optional(),
	})
	.openapi("DiscoverBrandChannelRequest");

const listBrandsRoute = createRoute({
	method: "get",
	path: "/api/operator/brands",
	operationId: "operatorListBrands",
	tags: ["Operator: Brands"],
	summary: "List all configured brand owners and their mapped domains.",
	responses: {
		200: {
			description: "Brand owners",
			content: { "application/json": { schema: z.object({ items: z.array(BrandOwnerSchema) }) } },
		},
		401: { description: "Unauthorized", content: { "application/json": { schema: ErrorResponseSchema } } },
	},
});

const createBrandRoute = createRoute({
	method: "post",
	path: "/api/operator/brands",
	operationId: "operatorCreateBrand",
	tags: ["Operator: Brands"],
	summary: "Create or upsert a brand owner channel configuration.",
	request: { body: { required: true, content: { "application/json": { schema: CreateBrandBodySchema } } } },
	responses: {
		201: { description: "Brand saved", content: { "application/json": { schema: BrandOwnerSchema } } },
		401: { description: "Unauthorized", content: { "application/json": { schema: ErrorResponseSchema } } },
	},
});

const getBrandRoute = createRoute({
	method: "get",
	path: "/api/operator/brands/{id}",
	operationId: "operatorGetBrand",
	tags: ["Operator: Brands"],
	summary: "Get a single brand owner by ID.",
	request: { params: z.object({ id: z.string().min(1).max(80) }) },
	responses: {
		200: { description: "Brand owner", content: { "application/json": { schema: BrandOwnerSchema } } },
		404: { description: "Not found", content: { "application/json": { schema: ErrorResponseSchema } } },
	},
});

const patchBrandRoute = createRoute({
	method: "patch",
	path: "/api/operator/brands/{id}",
	operationId: "operatorUpdateBrand",
	tags: ["Operator: Brands"],
	summary: "Update an existing brand owner configuration.",
	request: {
		params: z.object({ id: z.string().min(1).max(80) }),
		body: { required: true, content: { "application/json": { schema: PatchBrandBodySchema } } },
	},
	responses: {
		200: { description: "Brand updated", content: { "application/json": { schema: BrandOwnerSchema } } },
		404: { description: "Not found", content: { "application/json": { schema: ErrorResponseSchema } } },
	},
});

const deleteBrandRoute = createRoute({
	method: "delete",
	path: "/api/operator/brands/{id}",
	operationId: "operatorDeleteBrand",
	tags: ["Operator: Brands"],
	summary: "Delete a brand owner entry.",
	request: { params: z.object({ id: z.string().min(1).max(80) }) },
	responses: {
		200: { description: "Deleted", content: { "application/json": { schema: z.object({ ok: z.literal(true) }) } } },
		404: { description: "Not found", content: { "application/json": { schema: ErrorResponseSchema } } },
	},
});

const discoverBrandRoute = createRoute({
	method: "post",
	path: "/api/operator/brands/discover",
	operationId: "operatorDiscoverBrandChannel",
	tags: ["Operator: Brands"],
	summary: "Queue automated brand phishing-reporting channel discovery on BULK_QUEUE.",
	request: { body: { required: true, content: { "application/json": { schema: DiscoverBrandBodySchema } } } },
	responses: {
		202: {
			description: "Discovery queued",
			content: {
				"application/json": { schema: z.object({ ok: z.literal(true), jobId: z.string(), domain: z.string() }) },
			},
		},
	},
});

export function createOperatorBrandsRouter(): OpenAPIHono<ApiAppEnv> {
	const router = new OpenAPIHono<ApiAppEnv>();

	async function hydrateBrand(runtime: ApiAppEnv["Variables"]["runtime"], ownerId: string) {
		const [owner] = await runtime.db.select().from(brandOwners).where(eq(brandOwners.id, ownerId)).limit(1);
		if (!owner) return null;
		const doms = await runtime.db.select().from(brandOwnerDomains).where(eq(brandOwnerDomains.ownerId, ownerId));
		return {
			id: owner.id,
			name: owner.name,
			domainPattern: owner.domainPattern ?? null,
			domains: doms.map((d) => d.domain),
			channel: owner.channel,
			confidence: owner.confidence,
			source: owner.source,
			quote: owner.quote,
			transferBasis: owner.transferBasis ?? null,
			enabled: owner.enabled,
			updatedAt: owner.updatedAt.toISOString(),
		};
	}

	router.openapi(listBrandsRoute, async (c) => {
		const runtime = c.get("runtime");
		const [owners, doms] = await Promise.all([
			runtime.db.select().from(brandOwners),
			runtime.db.select().from(brandOwnerDomains),
		]);
		const byOwner = new Map<string, string[]>();
		for (const d of doms) {
			const arr = byOwner.get(d.ownerId) ?? [];
			arr.push(d.domain);
			byOwner.set(d.ownerId, arr);
		}
		return c.json(
			{
				items: owners.map((o) => ({
					id: o.id,
					name: o.name,
					domainPattern: o.domainPattern ?? null,
					domains: byOwner.get(o.id) ?? [],
					channel: o.channel,
					confidence: o.confidence,
					source: o.source,
					quote: o.quote,
					transferBasis: o.transferBasis ?? null,
					enabled: o.enabled,
					updatedAt: o.updatedAt.toISOString(),
				})),
			},
			200,
		);
	});

	router.openapi(createBrandRoute, async (c) => {
		const body = c.req.valid("json");
		const runtime = c.get("runtime");
		await runtime.repos.brandReports.upsertOwner({
			id: body.id,
			name: body.name,
			domainPattern: body.domainPattern ?? null,
			domains: body.domains,
			channel: body.channel as BrandChannel,
			confidence: body.confidence as BrandConfidence,
			source: body.source,
			quote: body.quote,
			actor: "operator",
			reason: body.reason,
			transferBasis: (body.transferBasis ?? null) as TransferBasis | null,
			enabled: body.enabled,
		});
		const saved = await hydrateBrand(runtime, body.id);
		return c.json(saved!, 201);
	});

	router.openapi(getBrandRoute, async (c) => {
		const { id } = c.req.valid("param");
		const found = await hydrateBrand(c.get("runtime"), id);
		if (!found) return c.json({ error: "Brand owner not found.", code: "NOT_FOUND" }, 404);
		return c.json(found, 200);
	});

	router.openapi(patchBrandRoute, async (c) => {
		const { id } = c.req.valid("param");
		const patch = c.req.valid("json");
		const runtime = c.get("runtime");
		const existing = await hydrateBrand(runtime, id);
		if (!existing) return c.json({ error: "Brand owner not found.", code: "NOT_FOUND" }, 404);

		await runtime.repos.brandReports.upsertOwner({
			id,
			name: patch.name ?? existing.name,
			domainPattern: patch.domainPattern !== undefined ? patch.domainPattern : existing.domainPattern,
			domains: patch.domains ?? existing.domains,
			channel: (patch.channel ?? existing.channel) as BrandChannel,
			confidence: (patch.confidence ?? existing.confidence) as BrandConfidence,
			source: patch.source ?? existing.source,
			quote: patch.quote ?? existing.quote,
			actor: "operator",
			reason: patch.reason ?? "Operator patch",
			transferBasis: (patch.transferBasis !== undefined
				? patch.transferBasis
				: existing.transferBasis) as TransferBasis | null,
			enabled: patch.enabled ?? existing.enabled,
		});
		const updated = await hydrateBrand(runtime, id);
		return c.json(updated!, 200);
	});

	router.openapi(deleteBrandRoute, async (c) => {
		const { id } = c.req.valid("param");
		const runtime = c.get("runtime");
		const deleted = await runtime.db
			.delete(brandOwners)
			.where(eq(brandOwners.id, id))
			.returning({ id: brandOwners.id });
		if (deleted.length === 0) return c.json({ error: "Brand owner not found.", code: "NOT_FOUND" }, 404);
		return c.json({ ok: true as const }, 200);
	});

	router.openapi(discoverBrandRoute, async (c) => {
		const body = c.req.valid("json");
		const domain = body.domain.trim().toLowerCase();
		const runtime = c.get("runtime");
		const now = new Date();
		await runtime.db
			.insert(brandChannelDiscoveries)
			.values({
				domain,
				brandName: body.brandName,
				officialUrl: body.officialUrl ?? "",
				status: "none",
				checkedAt: now,
				nextAttemptAt: now,
			})
			.onConflictDoUpdate({
				target: brandChannelDiscoveries.domain,
				set: { brandName: body.brandName, officialUrl: body.officialUrl ?? "", nextAttemptAt: now },
			});

		const job = await runtime.repos.abuse.enqueueJob({
			jobType: "discover_brand_channel",
			payload: { domain, brandName: body.brandName, officialUrl: body.officialUrl },
			dedupeKey: `discover_brand_channel:${domain}:${generateId().toString()}`,
		});
		await runtime.enqueueJob?.({
			jobId: job.id.toString(),
			jobType: "discover_brand_channel",
			tier: tierForJobType("discover_brand_channel"),
		});
		return c.json({ ok: true as const, jobId: job.id.toString(), domain }, 202);
	});

	return router;
}
