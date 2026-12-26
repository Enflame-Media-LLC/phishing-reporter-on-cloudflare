import { createRoute, OpenAPIHono, z } from "@hono/zod-openapi";
import { abuseTargets, campaignIndicators, mjpSessions } from "@phishing/db";
import { parseId } from "@phishing/shared";
import { desc, eq, inArray } from "drizzle-orm";
import type { ApiAppEnv } from "../../types";
import { ErrorResponseSchema, SnowflakeIdSchema } from "../schemas";

const DEFAULT_MJP_RECIPIENTS = [
	{
		id: "zcb-bayern",
		name: "Zentralstelle Cybercrime Bayern (Generalstaatsanwaltschaft Bamberg)",
		safeId: "DE.Justiz.ZCB.Bamberg",
	},
	{
		id: "lka-bw-cyber",
		name: "Landeskriminalamt Baden-Württemberg — Cybercrime",
		safeId: "DE.Polizei.LKA.BW",
	},
	{
		id: "bka-cyber",
		name: "Bundeskriminalamt — Abteilung Cybercrime (CC)",
		safeId: "DE.Polizei.BKA.CC",
	},
];

const MjpSubmissionSchema = z
	.object({
		id: SnowflakeIdSchema,
		campaignId: SnowflakeIdSchema,
		authorityId: z.string(),
		authorityName: z.string(),
		kind: z.enum(["complaint", "supplement"]),
		subject: z.string(),
		status: z.enum(["queued", "sending", "sent", "failed"]),
		siteCount: z.number().int(),
		createdAt: z.string(),
	})
	.openapi("MjpSubmission");

const MjpSessionPublicSchema = z
	.object({
		configured: z.boolean(),
		status: z.enum(["active", "expired", "disconnected"]),
		userDisplayName: z.string().nullable(),
		userSafeId: z.string().nullable(),
		incomingCount: z.number().int(),
		incomingUnreadCount: z.number().int(),
		lastError: z.string().nullable(),
		updatedAt: z.string().nullable(),
	})
	.openapi("MjpSessionStatus");

const listCampaignMjpRoute = createRoute({
	method: "get",
	path: "/api/operator/campaigns/{id}/mjp",
	operationId: "operatorListCampaignMjp",
	tags: ["Operator: MJP"],
	summary: "List MJP criminal referral filings for a campaign.",
	request: { params: z.object({ id: SnowflakeIdSchema }) },
	responses: {
		200: {
			description: "MJP filings",
			content: { "application/json": { schema: z.object({ items: z.array(MjpSubmissionSchema) }) } },
		},
		404: { description: "Campaign not found", content: { "application/json": { schema: ErrorResponseSchema } } },
	},
});

const createCampaignMjpRoute = createRoute({
	method: "post",
	path: "/api/operator/campaigns/{id}/mjp",
	operationId: "operatorQueueCampaignMjp",
	tags: ["Operator: MJP"],
	summary: "Queue a new MJP criminal complaint or supplement filing for a campaign.",
	request: {
		params: z.object({ id: SnowflakeIdSchema }),
		body: {
			required: true,
			content: {
				"application/json": {
					schema: z.object({
						authorityId: z.string().min(1).max(80),
						authorityName: z.string().min(1).max(200),
						readerSafeId: z.string().max(160).optional(),
						kind: z.enum(["complaint", "supplement"]).default("complaint"),
						subject: z.string().min(1).max(240),
					}),
				},
			},
		},
	},
	responses: {
		201: { description: "MJP filing queued", content: { "application/json": { schema: MjpSubmissionSchema } } },
		404: { description: "Campaign not found", content: { "application/json": { schema: ErrorResponseSchema } } },
	},
});

const mjpPdfRoute = createRoute({
	method: "get",
	path: "/api/operator/campaigns/{id}/mjp/pdf/{kind}",
	operationId: "operatorDownloadMjpPdf",
	tags: ["Operator: MJP"],
	summary: "Generate and download a Workers-safe MJP referral PDF (complaint or supplement).",
	request: {
		params: z.object({
			id: SnowflakeIdSchema,
			kind: z.enum(["complaint", "supplement"]),
		}),
		query: z.object({
			authorityName: z.string().max(200).optional(),
			caseReference: z.string().max(120).optional(),
		}),
	},
	responses: {
		200: {
			description: "Generated PDF document",
			content: { "application/pdf": { schema: z.string().openapi({ format: "binary" }) } },
		},
		404: { description: "Campaign not found", content: { "application/json": { schema: ErrorResponseSchema } } },
	},
});

const listMjpRecipientsRoute = createRoute({
	method: "get",
	path: "/api/operator/mjp/recipients",
	operationId: "operatorListMjpRecipients",
	tags: ["Operator: MJP"],
	summary: "List configured German MJP recipient authorities.",
	responses: {
		200: {
			description: "Recipients",
			content: {
				"application/json": {
					schema: z.object({
						recipients: z.array(z.object({ id: z.string(), name: z.string(), safeId: z.string() })),
					}),
				},
			},
		},
	},
});

const searchMjpRecipientsRoute = createRoute({
	method: "post",
	path: "/api/operator/mjp/recipients",
	operationId: "operatorSearchMjpRecipients",
	tags: ["Operator: MJP"],
	summary: "Filter MJP authorities by query string.",
	request: {
		body: { required: true, content: { "application/json": { schema: z.object({ query: z.string().max(120) }) } } },
	},
	responses: {
		200: {
			description: "Matching recipients",
			content: {
				"application/json": {
					schema: z.object({
						recipients: z.array(z.object({ id: z.string(), name: z.string(), safeId: z.string() })),
					}),
				},
			},
		},
	},
});

const getMjpSessionRoute = createRoute({
	method: "get",
	path: "/api/operator/mjp/session",
	operationId: "operatorGetMjpSession",
	tags: ["Operator: MJP"],
	summary: "Inspect current MJP session metadata (secrets redacted).",
	responses: {
		200: { description: "Session status", content: { "application/json": { schema: MjpSessionPublicSchema } } },
	},
});

const saveMjpSessionRoute = createRoute({
	method: "post",
	path: "/api/operator/mjp/session",
	operationId: "operatorSaveMjpSession",
	tags: ["Operator: MJP"],
	summary: "Save or refresh the active MJP session tokens.",
	request: {
		body: {
			required: true,
			content: {
				"application/json": {
					schema: z.object({
						jsessionId: z.string().min(1).max(512),
						xsrfToken: z.string().min(1).max(512),
						userDisplayName: z.string().max(200).optional(),
						userSafeId: z.string().max(200).optional(),
					}),
				},
			},
		},
	},
	responses: {
		200: { description: "Session saved", content: { "application/json": { schema: MjpSessionPublicSchema } } },
	},
});

const deleteMjpSessionRoute = createRoute({
	method: "delete",
	path: "/api/operator/mjp/session",
	operationId: "operatorDisconnectMjpSession",
	tags: ["Operator: MJP"],
	summary: "Disconnect and clear stored MJP session tokens.",
	responses: {
		200: {
			description: "Disconnected",
			content: { "application/json": { schema: z.object({ ok: z.literal(true) }) } },
		},
	},
});

export function createOperatorMjpRouter(): OpenAPIHono<ApiAppEnv> {
	const router = new OpenAPIHono<ApiAppEnv>();

	router.openapi(listCampaignMjpRoute, async (c) => {
		const { id } = c.req.valid("param");
		const campaignId = parseId(id);
		if (campaignId === undefined) return c.json({ error: "Campaign not found.", code: "NOT_FOUND" }, 404);
		const runtime = c.get("runtime");
		const camp = await runtime.repos.campaigns.getCampaign(campaignId);
		if (!camp) return c.json({ error: "Campaign not found.", code: "NOT_FOUND" }, 404);
		const rows = await runtime.repos.mjp.listForCampaign(campaignId);
		return c.json(
			{
				items: rows.map((r) => ({
					id: r.id.toString(),
					campaignId: r.campaignId.toString(),
					authorityId: r.authorityId,
					authorityName: r.authorityName,
					kind: r.kind,
					subject: r.subject,
					status: r.status,
					siteCount: r.siteCount,
					createdAt: r.createdAt.toISOString(),
				})),
			},
			200,
		);
	});

	router.openapi(createCampaignMjpRoute, async (c) => {
		const { id } = c.req.valid("param");
		const campaignId = parseId(id);
		if (campaignId === undefined) return c.json({ error: "Campaign not found.", code: "NOT_FOUND" }, 404);
		const runtime = c.get("runtime");
		const camp = await runtime.repos.campaigns.getCampaign(campaignId);
		if (!camp) return c.json({ error: "Campaign not found.", code: "NOT_FOUND" }, 404);

		const body = c.req.valid("json");
		const members = await runtime.repos.campaigns.listMembers(campaignId);
		const created = await runtime.repos.mjp.createSubmission({
			campaignId,
			authorityId: body.authorityId,
			authorityName: body.authorityName,
			readerSafeId: body.readerSafeId ?? null,
			kind: body.kind,
			subject: body.subject,
			memberKeys: members.map((m) => `${m.submissionId.toString()}:${m.reportId.toString()}`),
			siteCount: members.length,
		});

		return c.json(
			{
				id: created.id.toString(),
				campaignId: created.campaignId.toString(),
				authorityId: created.authorityId,
				authorityName: created.authorityName,
				kind: created.kind,
				subject: created.subject,
				status: created.status,
				siteCount: created.siteCount,
				createdAt: created.createdAt.toISOString(),
			},
			201,
		);
	});

	router.openapi(mjpPdfRoute, async (c) => {
		const { id, kind } = c.req.valid("param");
		const { authorityName, caseReference } = c.req.valid("query");
		const campaignId = parseId(id);
		if (campaignId === undefined) return c.json({ error: "Campaign not found.", code: "NOT_FOUND" }, 404);

		const runtime = c.get("runtime");
		const camp = await runtime.repos.campaigns.getCampaign(campaignId);
		if (!camp) return c.json({ error: "Campaign not found.", code: "NOT_FOUND" }, 404);

		const members = await runtime.repos.campaigns.listMembers(campaignId);
		const reportIds = members.map((m) => m.reportId);
		const targetRows =
			reportIds.length > 0
				? await runtime.db.select().from(abuseTargets).where(inArray(abuseTargets.reportId, reportIds))
				: [];
		const domains = Array.from(new Set(targetRows.map((t) => t.normalizedTarget)));
		const indRows =
			reportIds.length > 0
				? await runtime.db
						.select()
						.from(campaignIndicators)
						.where(inArray(campaignIndicators.reportId, reportIds))
						.orderBy(desc(campaignIndicators.createdAt))
						.limit(60)
				: [];

		// Lazy-import pdf-lib generator only when the PDF endpoint is invoked!
		const { generateMjpPdf } = await import("@phishing/core/referral/pdf");
		const pdfBytes = await generateMjpPdf({
			kind,
			campaignId: id,
			campaignTitle: camp.title ?? `Kampagne #${id}`,
			campaignSummary: camp.summary,
			authorityName: authorityName ?? DEFAULT_MJP_RECIPIENTS[0]!.name,
			complainantName: c.env.REFERRAL_COMPLAINANT_NAME ?? "Phishing Support Operator",
			complainantAddress: c.env.REFERRAL_COMPLAINANT_ADDRESS ?? "spamreport.enflamemedia.com",
			complainantPhone: c.env.REFERRAL_COMPLAINANT_PHONE ?? null,
			siteUrl: c.get("siteUrl"),
			domains,
			indicators: indRows.map((i) => ({ kind: i.kind, value: i.value })),
			caseReference: caseReference ?? null,
		});

		return new Response(new Uint8Array(pdfBytes), {
			status: 200,
			headers: {
				"Content-Type": "application/pdf",
				"Content-Length": String(pdfBytes.byteLength),
				"Content-Disposition": `attachment; filename="campaign-${id}-mjp-${kind}.pdf"`,
				"Cache-Control": "no-store",
				"X-Content-Type-Options": "nosniff",
			},
		}) as never;
	});

	router.openapi(listMjpRecipientsRoute, (c) => c.json({ recipients: DEFAULT_MJP_RECIPIENTS }, 200));

	router.openapi(searchMjpRecipientsRoute, (c) => {
		const q = c.req.valid("json").query.trim().toLowerCase();
		const filtered = q
			? DEFAULT_MJP_RECIPIENTS.filter(
					(r) =>
						r.name.toLowerCase().includes(q) || r.id.toLowerCase().includes(q) || r.safeId.toLowerCase().includes(q),
				)
			: DEFAULT_MJP_RECIPIENTS;
		return c.json({ recipients: filtered }, 200);
	});

	router.openapi(getMjpSessionRoute, async (c) => {
		const session = await c.get("runtime").repos.mjp.getSession();
		return c.json(
			{
				configured: Boolean(session && session.status === "active"),
				status: session?.status ?? ("disconnected" as const),
				userDisplayName: session?.userDisplayName ?? null,
				userSafeId: session?.userSafeId ?? null,
				incomingCount: session?.incomingCount ?? 0,
				incomingUnreadCount: session?.incomingUnreadCount ?? 0,
				lastError: session?.lastError ?? null,
				updatedAt: session?.updatedAt.toISOString() ?? null,
			},
			200,
		);
	});

	router.openapi(saveMjpSessionRoute, async (c) => {
		const body = c.req.valid("json");
		const runtime = c.get("runtime");
		await runtime.repos.mjp.saveSession({
			jsessionId: body.jsessionId,
			xsrfToken: body.xsrfToken,
			status: "active",
			userDisplayName: body.userDisplayName ?? null,
			userSafeId: body.userSafeId ?? null,
		});
		const session = await runtime.repos.mjp.getSession();
		return c.json(
			{
				configured: true,
				status: session?.status ?? ("active" as const),
				userDisplayName: session?.userDisplayName ?? null,
				userSafeId: session?.userSafeId ?? null,
				incomingCount: session?.incomingCount ?? 0,
				incomingUnreadCount: session?.incomingUnreadCount ?? 0,
				lastError: session?.lastError ?? null,
				updatedAt: session?.updatedAt.toISOString() ?? null,
			},
			200,
		);
	});

	router.openapi(deleteMjpSessionRoute, async (c) => {
		const runtime = c.get("runtime");
		await runtime.db
			.update(mjpSessions)
			.set({ jsessionId: "", xsrfToken: "", status: "disconnected", updatedAt: new Date() })
			.where(eq(mjpSessions.id, 1));
		return c.json({ ok: true as const }, 200);
	});

	return router;
}
