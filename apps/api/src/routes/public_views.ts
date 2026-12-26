import { createRoute, OpenAPIHono, z } from "@hono/zod-openapi";
import { computeProviderStats } from "@phishing/core/domain/provider_stats";
import { abuseProviderRoutes, abuseTargets, campaignIndicators } from "@phishing/db";
import { parseId } from "@phishing/shared";
import { desc, eq } from "drizzle-orm";
import type { ApiAppEnv } from "../types";
import {
	ErrorResponseSchema,
	getDefaultEdgeCache,
	scheduleBackground,
	SnowflakeIdSchema,
	withoutBackendSecrets,
} from "./schemas";

const PublicReportSummarySchema = z
	.object({
		id: SnowflakeIdSchema,
		submissionId: SnowflakeIdSchema.nullable(),
		campaignId: SnowflakeIdSchema.nullable(),
		allegationCategory: z.string(),
		description: z.string(),
		status: z.string(),
		createdAt: z.string(),
		updatedAt: z.string(),
	})
	.openapi("PublicReportSummary");

const PublicReportDetailSchema = PublicReportSummarySchema.extend({
	targets: z.array(
		z.object({
			id: SnowflakeIdSchema,
			normalizedTarget: z.string(),
			targetType: z.string(),
			observedUrls: z.array(z.string()),
		}),
	),
	routes: z.array(
		z.object({
			id: SnowflakeIdSchema,
			providerRegistryKey: z.string(),
			providerDisplayName: z.string(),
			routeType: z.string(),
			status: z.string(),
		}),
	),
}).openapi("PublicReportDetail");

const PublicCampaignDetailSchema = z
	.object({
		id: SnowflakeIdSchema,
		title: z.string().nullable(),
		summary: z.string().nullable(),
		memberCount: z.number().int(),
		members: z.array(
			z.object({
				submissionId: SnowflakeIdSchema,
				reportId: SnowflakeIdSchema,
				joinedAt: z.string(),
			}),
		),
		indicators: z.array(
			z.object({
				id: SnowflakeIdSchema,
				kind: z.string(),
				value: z.string(),
				links: z.boolean(),
			}),
		),
		createdAt: z.string(),
		updatedAt: z.string(),
	})
	.openapi("PublicCampaignDetail");

const ProviderStatSchema = z
	.object({
		provider: z.string(),
		totalReports: z.number().int(),
		takenDownCount: z.number().int(),
		takedownRate: z.number(),
		medianHoursToTakedown: z.number().nullable(),
	})
	.openapi("ProviderStatSummary");

const RecentPublicResponseSchema = z
	.object({
		submissions: z.array(
			z.object({
				id: SnowflakeIdSchema,
				kind: z.enum(["website", "email"]),
				status: z.string(),
				siteGroup: z.string().nullable(),
				title: z.string().nullable(),
				createdAt: z.string(),
			}),
		),
		reports: z.array(PublicReportSummarySchema),
		counts: z.record(z.string(), z.number().int()),
	})
	.openapi("RecentPublicResponse");

const recentRoute = createRoute({
	method: "get",
	path: "/api/public/recent",
	operationId: "listPublicRecent",
	tags: ["Public"],
	summary: "Fetch recent public submissions, reports, and status counts.",
	responses: {
		200: {
			description: "Recent public snapshot",
			content: { "application/json": { schema: RecentPublicResponseSchema } },
		},
	},
});

const listReportsRoute = createRoute({
	method: "get",
	path: "/api/public/reports",
	operationId: "listPublicReports",
	tags: ["Public"],
	summary: "List public abuse reports.",
	request: {
		query: z.object({ limit: z.coerce.number().int().min(1).max(200).optional() }),
	},
	responses: {
		200: {
			description: "Abuse reports",
			content: { "application/json": { schema: z.object({ items: z.array(PublicReportSummarySchema) }) } },
		},
	},
});

const getReportRoute = createRoute({
	method: "get",
	path: "/api/public/reports/{id}",
	operationId: "getPublicReport",
	tags: ["Public"],
	summary: "Get sanitized public detail for an abuse report.",
	request: { params: z.object({ id: SnowflakeIdSchema }) },
	responses: {
		200: { description: "Report detail", content: { "application/json": { schema: PublicReportDetailSchema } } },
		404: { description: "Not found", content: { "application/json": { schema: ErrorResponseSchema } } },
	},
});

const getCampaignRoute = createRoute({
	method: "get",
	path: "/api/public/campaigns/{id}",
	operationId: "getPublicCampaign",
	tags: ["Public"],
	summary: "Get sanitized public detail for a campaign.",
	request: { params: z.object({ id: SnowflakeIdSchema }) },
	responses: {
		200: { description: "Campaign detail", content: { "application/json": { schema: PublicCampaignDetailSchema } } },
		404: { description: "Not found", content: { "application/json": { schema: ErrorResponseSchema } } },
	},
});

const listProvidersRoute = createRoute({
	method: "get",
	path: "/api/public/providers",
	operationId: "listPublicProviders",
	tags: ["Public"],
	summary: "List aggregated takedown statistics by hosting/registrar provider.",
	responses: {
		200: {
			description: "Provider stats",
			content: { "application/json": { schema: z.object({ providers: z.array(ProviderStatSchema) }) } },
		},
	},
});

const getProviderRoute = createRoute({
	method: "get",
	path: "/api/public/providers/{slug}",
	operationId: "getPublicProvider",
	tags: ["Public"],
	summary: "Get aggregated statistics for a single provider slug.",
	request: { params: z.object({ slug: z.string().min(1).max(120) }) },
	responses: {
		200: { description: "Provider detail", content: { "application/json": { schema: ProviderStatSchema } } },
		404: { description: "Provider not found", content: { "application/json": { schema: ErrorResponseSchema } } },
	},
});

export function createPublicViewsRouter(): OpenAPIHono<ApiAppEnv> {
	const router = new OpenAPIHono<ApiAppEnv>();

	router.openapi(recentRoute, async (c) => {
		const cache = getDefaultEdgeCache();
		const cacheKey = new Request(c.req.url, { method: "GET" });
		const cached = cache ? await cache.match(cacheKey) : undefined;
		if (cached) return cached as never;

		const runtime = c.get("runtime");
		const [tiles, reports, counts] = await Promise.all([
			runtime.repos.submissions.listTiles({ limit: 25 }),
			runtime.repos.abuse.listReports(25),
			runtime.repos.submissions.countByStatus(),
		]);

		const payload = withoutBackendSecrets({
			submissions: tiles.map((t) => ({
				id: t.id.toString(),
				kind: t.kind,
				status: t.status,
				siteGroup: t.siteGroup ?? null,
				title: t.title ?? null,
				createdAt: t.createdAt.toISOString(),
			})),
			reports: reports.map((r) => ({
				id: r.id.toString(),
				submissionId: r.submissionId?.toString() ?? null,
				campaignId: r.campaignId?.toString() ?? null,
				allegationCategory: r.allegationCategory,
				description: r.description,
				status: r.status,
				createdAt: r.createdAt.toISOString(),
				updatedAt: r.updatedAt.toISOString(),
			})),
			counts,
		});

		const res = c.json(payload, 200, { "Cache-Control": "public, max-age=30" });
		if (cache) scheduleBackground(c, cache.put(cacheKey, res.clone()));
		return res;
	});

	router.openapi(listReportsRoute, async (c) => {
		const { limit } = c.req.valid("query");
		const runtime = c.get("runtime");
		const reports = await runtime.repos.abuse.listReports(limit ?? 50);

		return c.json(
			{
				items: reports.map((r) => ({
					id: r.id.toString(),
					submissionId: r.submissionId?.toString() ?? null,
					campaignId: r.campaignId?.toString() ?? null,
					allegationCategory: r.allegationCategory,
					description: r.description,
					status: r.status,
					createdAt: r.createdAt.toISOString(),
					updatedAt: r.updatedAt.toISOString(),
				})),
			},
			200,
		);
	});

	router.openapi(getReportRoute, async (c) => {
		const { id } = c.req.valid("param");
		const reportId = parseId(id);
		if (reportId === undefined) {
			return c.json({ error: "Report not found.", code: "NOT_FOUND" }, 404);
		}
		const runtime = c.get("runtime");
		const report = await runtime.repos.abuse.getReport(reportId);
		if (!report) {
			return c.json({ error: "Report not found.", code: "NOT_FOUND" }, 404);
		}

		const [targets, routes] = await Promise.all([
			runtime.db.select().from(abuseTargets).where(eq(abuseTargets.reportId, reportId)),
			runtime.db.select().from(abuseProviderRoutes).where(eq(abuseProviderRoutes.reportId, reportId)),
		]);

		return c.json(
			{
				id: report.id.toString(),
				submissionId: report.submissionId?.toString() ?? null,
				campaignId: report.campaignId?.toString() ?? null,
				allegationCategory: report.allegationCategory,
				description: report.description,
				status: report.status,
				createdAt: report.createdAt.toISOString(),
				updatedAt: report.updatedAt.toISOString(),
				targets: targets.map((t) => ({
					id: t.id.toString(),
					normalizedTarget: t.normalizedTarget,
					targetType: t.targetType,
					observedUrls: Array.isArray(t.observedUrls) ? (t.observedUrls as string[]) : [],
				})),
				routes: routes.map((r) => ({
					id: r.id.toString(),
					providerRegistryKey: r.providerRegistryKey,
					providerDisplayName: r.providerDisplayName,
					routeType: r.routeType,
					status: r.status,
				})),
			},
			200,
		);
	});

	router.openapi(getCampaignRoute, async (c) => {
		const { id } = c.req.valid("param");
		const campaignId = parseId(id);
		if (campaignId === undefined) {
			return c.json({ error: "Campaign not found.", code: "NOT_FOUND" }, 404);
		}
		const runtime = c.get("runtime");
		const campaign = await runtime.repos.campaigns.getCampaign(campaignId);
		if (!campaign) {
			return c.json({ error: "Campaign not found.", code: "NOT_FOUND" }, 404);
		}

		const members = await runtime.repos.campaigns.listMembers(campaignId);
		const memberSubmissionIds = new Set(members.map((m) => m.submissionId.toString()));
		const allIndicators =
			members.length > 0
				? await runtime.db.select().from(campaignIndicators).orderBy(desc(campaignIndicators.createdAt)).limit(200)
				: [];
		const scopedIndicators = allIndicators.filter((ind) => memberSubmissionIds.has(ind.submissionId.toString()));

		return c.json(
			{
				id: campaign.id.toString(),
				title: campaign.title ?? null,
				summary: campaign.summary ?? null,
				memberCount: members.length,
				members: members.map((m) => ({
					submissionId: m.submissionId.toString(),
					reportId: m.reportId.toString(),
					joinedAt: m.joinedAt.toISOString(),
				})),
				indicators: scopedIndicators.map((ind) => ({
					id: ind.id.toString(),
					kind: ind.kind,
					value: ind.value,
					links: ind.links,
				})),
				createdAt: campaign.createdAt.toISOString(),
				updatedAt: campaign.updatedAt.toISOString(),
			},
			200,
		);
	});

	router.openapi(listProvidersRoute, async (c) => {
		const runtime = c.get("runtime");
		const routes = await runtime.db.select().from(abuseProviderRoutes).limit(1000);
		const observations = routes.map((r) => ({
			provider: r.providerRegistryKey,
			takenDown: r.status === "acknowledged" || r.status === "submitted",
		}));
		return c.json({ providers: computeProviderStats(observations) }, 200);
	});

	router.openapi(getProviderRoute, async (c) => {
		const { slug } = c.req.valid("param");
		const runtime = c.get("runtime");
		const routes = await runtime.db
			.select()
			.from(abuseProviderRoutes)
			.where(eq(abuseProviderRoutes.providerRegistryKey, slug))
			.limit(1000);
		if (routes.length === 0) {
			return c.json({ error: "Provider not found.", code: "NOT_FOUND" }, 404);
		}
		const [summary] = computeProviderStats(
			routes.map((r) => ({
				provider: r.providerRegistryKey,
				takenDown: r.status === "acknowledged" || r.status === "submitted",
			})),
		);
		return c.json(summary!, 200);
	});

	return router;
}
