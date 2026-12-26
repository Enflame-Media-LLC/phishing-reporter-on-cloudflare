import { createRoute, OpenAPIHono, z } from "@hono/zod-openapi";
import { abuseArtifacts, abuseTargets, campaignIndicators } from "@phishing/db";
import { generateId, parseId, tierForJobType } from "@phishing/shared";
import { desc, eq } from "drizzle-orm";
import type { ApiAppEnv } from "../../types";
import { ErrorResponseSchema, SnowflakeIdSchema } from "../schemas";

const ARTIFACT_SANDBOX_CSP = "sandbox; default-src 'none'; img-src 'self'; style-src 'none'; script-src 'none'";

const OperatorCampaignSchema = z
	.object({
		id: SnowflakeIdSchema,
		title: z.string().nullable(),
		summary: z.string().nullable(),
		mergedInto: SnowflakeIdSchema.nullable(),
		createdAt: z.string(),
		updatedAt: z.string(),
	})
	.openapi("OperatorCampaignSummary");

const listCampaignsRoute = createRoute({
	method: "get",
	path: "/api/operator/campaigns",
	operationId: "operatorListCampaigns",
	tags: ["Operator: Campaigns"],
	summary: "List campaigns for operator triage.",
	request: { query: z.object({ limit: z.coerce.number().int().min(1).max(200).optional() }) },
	responses: {
		200: {
			description: "Campaign list",
			content: { "application/json": { schema: z.object({ items: z.array(OperatorCampaignSchema) }) } },
		},
	},
});

const getCampaignRoute = createRoute({
	method: "get",
	path: "/api/operator/campaigns/{id}",
	operationId: "operatorGetCampaign",
	tags: ["Operator: Campaigns"],
	summary: "Get detailed campaign view including members and indicators.",
	request: { params: z.object({ id: SnowflakeIdSchema }) },
	responses: {
		200: {
			description: "Campaign detail",
			content: {
				"application/json": {
					schema: OperatorCampaignSchema.extend({
						members: z.array(
							z.object({ submissionId: SnowflakeIdSchema, reportId: SnowflakeIdSchema, joinedAt: z.string() }),
						),
						indicators: z.array(
							z.object({ id: SnowflakeIdSchema, kind: z.string(), value: z.string(), links: z.boolean() }),
						),
					}),
				},
			},
		},
		404: { description: "Not found", content: { "application/json": { schema: ErrorResponseSchema } } },
	},
});

const rebuildCampaignsRoute = createRoute({
	method: "post",
	path: "/api/operator/campaigns/rebuild",
	operationId: "operatorRebuildCampaigns",
	tags: ["Operator: Campaigns"],
	summary: "Queue campaign clustering & summary rebuild on BULK_QUEUE.",
	request: {
		body: {
			required: false,
			content: { "application/json": { schema: z.object({ campaignId: SnowflakeIdSchema.optional() }) } },
		},
	},
	responses: {
		202: {
			description: "Rebuild queued",
			content: { "application/json": { schema: z.object({ ok: z.literal(true), jobId: SnowflakeIdSchema }) } },
		},
	},
});

const brandReportsRoute = createRoute({
	method: "post",
	path: "/api/operator/campaigns/{id}/brand-reports",
	operationId: "operatorSendCampaignBrandReports",
	tags: ["Operator: Campaigns"],
	summary: "Queue brand owner notifications for a campaign on BULK_QUEUE.",
	request: {
		params: z.object({ id: SnowflakeIdSchema }),
		body: {
			required: false,
			content: { "application/json": { schema: z.object({ ownerIds: z.array(z.string()).optional() }) } },
		},
	},
	responses: {
		202: {
			description: "Brand reports queued",
			content: { "application/json": { schema: z.object({ ok: z.literal(true), jobId: SnowflakeIdSchema }) } },
		},
		404: { description: "Not found", content: { "application/json": { schema: ErrorResponseSchema } } },
	},
});

const sharingRoute = createRoute({
	method: "post",
	path: "/api/operator/campaigns/{id}/sharing",
	operationId: "operatorShareCampaign",
	tags: ["Operator: Campaigns"],
	summary: "Queue threat-intelligence sharing for a campaign on PRIORITY_QUEUE.",
	request: {
		params: z.object({ id: SnowflakeIdSchema }),
		body: {
			required: false,
			content: { "application/json": { schema: z.object({ channel: z.string().min(1).max(60).optional() }) } },
		},
	},
	responses: {
		202: {
			description: "Sharing queued",
			content: { "application/json": { schema: z.object({ ok: z.literal(true), jobId: SnowflakeIdSchema }) } },
		},
		404: { description: "Not found", content: { "application/json": { schema: ErrorResponseSchema } } },
	},
});

const referralsRoute = createRoute({
	method: "post",
	path: "/api/operator/campaigns/{id}/referrals",
	operationId: "operatorDraftCampaignReferral",
	tags: ["Operator: Campaigns"],
	summary: "Draft a criminal complaint, supplement, or preservation referral route awaiting operator approval.",
	request: {
		params: z.object({ id: SnowflakeIdSchema }),
		body: {
			required: true,
			content: {
				"application/json": {
					schema: z.discriminatedUnion("action", [
						z.object({ action: z.literal("complaint"), authorityId: z.string().min(1).max(60) }),
						z.object({ action: z.literal("supplement"), authorityId: z.string().min(1).max(60) }),
						z.object({ action: z.literal("preservation") }),
					]),
				},
			},
		},
	},
	responses: {
		201: {
			description: "Draft routes created",
			content: { "application/json": { schema: z.object({ routeIds: z.array(SnowflakeIdSchema) }) } },
		},
		404: { description: "Not found", content: { "application/json": { schema: ErrorResponseSchema } } },
	},
});

const referralAttachmentRoute = createRoute({
	method: "get",
	path: "/api/operator/referral-attachments/{artifactId}",
	operationId: "operatorGetReferralAttachment",
	tags: ["Operator: Campaigns"],
	summary: "Stream a private referral attachment from R2 (operator-only).",
	request: { params: z.object({ artifactId: SnowflakeIdSchema }) },
	responses: {
		200: {
			description: "Attachment binary stream",
			content: { "application/octet-stream": { schema: z.string().openapi({ format: "binary" }) } },
		},
		404: { description: "Not found", content: { "application/json": { schema: ErrorResponseSchema } } },
	},
});

export function createOperatorCampaignsRouter(): OpenAPIHono<ApiAppEnv> {
	const router = new OpenAPIHono<ApiAppEnv>();

	router.openapi(listCampaignsRoute, async (c) => {
		const { limit } = c.req.valid("query");
		const rows = await c.get("runtime").repos.campaigns.listCampaigns(limit ?? 50);
		return c.json(
			{
				items: rows.map((row) => ({
					id: row.id.toString(),
					title: row.title ?? null,
					summary: row.summary ?? null,
					mergedInto: row.mergedInto?.toString() ?? null,
					createdAt: row.createdAt.toISOString(),
					updatedAt: row.updatedAt.toISOString(),
				})),
			},
			200,
		);
	});

	router.openapi(getCampaignRoute, async (c) => {
		const { id } = c.req.valid("param");
		const campaignId = parseId(id);
		if (campaignId === undefined) return c.json({ error: "Campaign not found.", code: "NOT_FOUND" }, 404);
		const runtime = c.get("runtime");
		const camp = await runtime.repos.campaigns.getCampaign(campaignId);
		if (!camp) return c.json({ error: "Campaign not found.", code: "NOT_FOUND" }, 404);
		const members = await runtime.repos.campaigns.listMembers(campaignId);
		const subIds = new Set(members.map((m) => m.submissionId.toString()));
		const allInd = await runtime.db
			.select()
			.from(campaignIndicators)
			.orderBy(desc(campaignIndicators.createdAt))
			.limit(200);
		return c.json(
			{
				id: camp.id.toString(),
				title: camp.title ?? null,
				summary: camp.summary ?? null,
				mergedInto: camp.mergedInto?.toString() ?? null,
				createdAt: camp.createdAt.toISOString(),
				updatedAt: camp.updatedAt.toISOString(),
				members: members.map((m) => ({
					submissionId: m.submissionId.toString(),
					reportId: m.reportId.toString(),
					joinedAt: m.joinedAt.toISOString(),
				})),
				indicators: allInd
					.filter((i) => subIds.has(i.submissionId.toString()))
					.map((i) => ({ id: i.id.toString(), kind: i.kind, value: i.value, links: i.links })),
			},
			200,
		);
	});

	router.openapi(rebuildCampaignsRoute, async (c) => {
		const body = (await c.req.json().catch(() => ({}))) as { campaignId?: string };
		const runtime = c.get("runtime");
		const job = await runtime.repos.abuse.enqueueJob({
			jobType: "describe_campaign",
			payload: { rebuild: true, ...(body.campaignId ? { campaignId: body.campaignId } : {}) },
			dedupeKey: `describe_campaign:rebuild:${generateId().toString()}`,
		});
		await runtime.enqueueJob?.({
			jobId: job.id.toString(),
			jobType: "describe_campaign",
			tier: tierForJobType("describe_campaign"),
		});
		return c.json({ ok: true as const, jobId: job.id.toString() }, 202);
	});

	router.openapi(brandReportsRoute, async (c) => {
		const { id } = c.req.valid("param");
		const campaignId = parseId(id);
		if (campaignId === undefined) return c.json({ error: "Campaign not found.", code: "NOT_FOUND" }, 404);
		const runtime = c.get("runtime");
		const camp = await runtime.repos.campaigns.getCampaign(campaignId);
		if (!camp) return c.json({ error: "Campaign not found.", code: "NOT_FOUND" }, 404);
		const body = (await c.req.json().catch(() => ({}))) as { ownerIds?: string[] };
		const job = await runtime.repos.abuse.enqueueJob({
			jobType: "send_brand_reports",
			payload: { campaignId: id, ownerIds: body.ownerIds ?? [] },
			dedupeKey: `send_brand_reports:${id}:${generateId().toString()}`,
		});
		await runtime.enqueueJob?.({
			jobId: job.id.toString(),
			jobType: "send_brand_reports",
			tier: tierForJobType("send_brand_reports"),
		});
		return c.json({ ok: true as const, jobId: job.id.toString() }, 202);
	});

	router.openapi(sharingRoute, async (c) => {
		const { id } = c.req.valid("param");
		const campaignId = parseId(id);
		if (campaignId === undefined) return c.json({ error: "Campaign not found.", code: "NOT_FOUND" }, 404);
		const runtime = c.get("runtime");
		const camp = await runtime.repos.campaigns.getCampaign(campaignId);
		if (!camp) return c.json({ error: "Campaign not found.", code: "NOT_FOUND" }, 404);
		const body = (await c.req.json().catch(() => ({}))) as { channel?: string };
		const job = await runtime.repos.abuse.enqueueJob({
			jobType: "share_campaign",
			payload: { campaignId: id, channel: body.channel ?? "default" },
			dedupeKey: `share_campaign:${id}:${generateId().toString()}`,
		});
		await runtime.enqueueJob?.({
			jobId: job.id.toString(),
			jobType: "share_campaign",
			tier: tierForJobType("share_campaign"),
		});
		return c.json({ ok: true as const, jobId: job.id.toString() }, 202);
	});

	router.openapi(referralsRoute, async (c) => {
		const { id } = c.req.valid("param");
		const campaignId = parseId(id);
		if (campaignId === undefined) return c.json({ error: "Campaign not found.", code: "NOT_FOUND" }, 404);
		const runtime = c.get("runtime");
		const camp = await runtime.repos.campaigns.getCampaign(campaignId);
		if (!camp) return c.json({ error: "Campaign not found.", code: "NOT_FOUND" }, 404);

		const action = c.req.valid("json");
		const members = await runtime.repos.campaigns.listMembers(campaignId);
		const primaryMember = members[0];
		if (!primaryMember) {
			return c.json({ error: "Campaign has no member reports to attach referral.", code: "NOT_FOUND" }, 404);
		}
		const [target] = await runtime.db
			.select()
			.from(abuseTargets)
			.where(eq(abuseTargets.reportId, primaryMember.reportId))
			.limit(1);
		if (!target) {
			return c.json({ error: "No abuse target found for campaign member.", code: "NOT_FOUND" }, 404);
		}

		const authorityId = action.action === "preservation" ? "preservation" : action.authorityId;
		const draftRoute = await runtime.repos.abuse.createRoute({
			reportId: primaryMember.reportId,
			targetId: target.id,
			routeKey: `referral:${action.action}:${authorityId}:${generateId().toString()}`,
			providerRegistryKey: `referral-${authorityId}`,
			providerDisplayName: `Referral (${authorityId})`,
			routeType: "email",
			resolverProvenance: { source: "operator_referral", action: action.action, campaignId: id },
			resolutionSnapshot: {
				action: action.action,
				authorityId,
				campaignId: id,
				draftSubject: `Referral ${action.action} — Campaign #${id}`,
			},
			status: "awaiting_approval",
		});

		await runtime.repos.abuse.appendEvent({
			reportId: primaryMember.reportId,
			routeId: draftRoute.id,
			eventType: "referral.drafted",
			data: { campaignId: id, action: action.action, authorityId },
		});

		return c.json({ routeIds: [draftRoute.id.toString()] }, 201);
	});

	router.openapi(referralAttachmentRoute, async (c) => {
		const { artifactId } = c.req.valid("param");
		const parsedId = parseId(artifactId);
		if (parsedId === undefined) return c.json({ error: "Attachment not found.", code: "NOT_FOUND" }, 404);
		const runtime = c.get("runtime");
		const [row] = await runtime.db.select().from(abuseArtifacts).where(eq(abuseArtifacts.id, parsedId)).limit(1);
		if (!row) return c.json({ error: "Attachment not found.", code: "NOT_FOUND" }, 404);
		const stream = await runtime.blobs.getBlobStream(row.sha256);
		if (!stream) return c.json({ error: "Attachment blob missing.", code: "NOT_FOUND" }, 404);

		const safeName = row.name.replace(/[^a-zA-Z0-9._-]/g, "_").slice(0, 120) || `attachment-${artifactId}`;
		return new Response(stream.body, {
			status: 200,
			headers: {
				"Content-Type": row.mimeType ?? stream.contentType ?? "application/octet-stream",
				"Content-Length": String(stream.size),
				"Content-Disposition": `attachment; filename="${safeName}"`,
				"Content-Security-Policy": ARTIFACT_SANDBOX_CSP,
				"X-Content-Type-Options": "nosniff",
				"Cache-Control": "no-store",
			},
		}) as never;
	});

	return router;
}
