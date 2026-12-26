import { createRoute, OpenAPIHono, z } from "@hono/zod-openapi";
import { abuseEvents, abuseProviderRoutes, abuseTargets } from "@phishing/db";
import { generateId, parseId, tierForJobType } from "@phishing/shared";
import { desc, eq } from "drizzle-orm";
import type { ApiAppEnv } from "../../types";
import { ErrorResponseSchema, SnowflakeIdSchema } from "../schemas";

const DraftedMailDetailSchema = z
	.object({
		routeId: SnowflakeIdSchema,
		reportId: SnowflakeIdSchema,
		providerDisplayName: z.string(),
		verifiedEmail: z.string().nullable(),
		status: z.string(),
		draft: z.record(z.string(), z.unknown()),
	})
	.openapi("OperatorDraftedMailDetail");

const getDraftedMailRoute = createRoute({
	method: "get",
	path: "/api/operator/drafted-mails/{routeId}",
	operationId: "operatorGetDraftedMail",
	tags: ["Operator: Approvals"],
	summary: "Inspect a drafted abuse email awaiting operator approval.",
	request: { params: z.object({ routeId: SnowflakeIdSchema }) },
	responses: {
		200: { description: "Drafted mail", content: { "application/json": { schema: DraftedMailDetailSchema } } },
		404: { description: "Route not found", content: { "application/json": { schema: ErrorResponseSchema } } },
	},
});

const actDraftedMailRoute = createRoute({
	method: "post",
	path: "/api/operator/drafted-mails/{routeId}",
	operationId: "operatorActOnDraftedMail",
	tags: ["Operator: Approvals"],
	summary: "Atomically approve or discard a drafted abuse mail route via D1 CAS.",
	request: {
		params: z.object({ routeId: SnowflakeIdSchema }),
		body: {
			required: true,
			content: {
				"application/json": {
					schema: z.object({
						action: z.enum(["approve", "discard"]),
						subject: z.string().max(240).optional(),
						body: z.string().max(20_000).optional(),
						reason: z.string().max(500).optional(),
					}),
				},
			},
		},
	},
	responses: {
		200: {
			description: "Route transitioned",
			content: {
				"application/json": {
					schema: z.object({
						ok: z.literal(true),
						routeId: SnowflakeIdSchema,
						status: z.string(),
						jobId: SnowflakeIdSchema.nullable(),
					}),
				},
			},
		},
		404: { description: "Route not found", content: { "application/json": { schema: ErrorResponseSchema } } },
		409: { description: "Route already processed", content: { "application/json": { schema: ErrorResponseSchema } } },
	},
});

const getEscalationPlanRoute = createRoute({
	method: "get",
	path: "/api/operator/escalation-plan",
	operationId: "operatorGetEscalationPlan",
	tags: ["Operator: Approvals"],
	summary: "List active targets eligible for manual escalation actions.",
	responses: {
		200: {
			description: "Escalation plan",
			content: {
				"application/json": {
					schema: z.object({
						items: z.array(
							z.object({
								targetId: SnowflakeIdSchema,
								reportId: SnowflakeIdSchema,
								normalizedTarget: z.string(),
								status: z.string(),
							}),
						),
					}),
				},
			},
		},
	},
});

const actEscalationPlanRoute = createRoute({
	method: "post",
	path: "/api/operator/escalation-plan",
	operationId: "operatorActEscalationPlan",
	tags: ["Operator: Approvals"],
	summary: "Send now or skip planned escalation steps.",
	request: {
		body: {
			required: true,
			content: {
				"application/json": {
					schema: z.object({
						action: z.enum(["send_now", "skip"]),
						steps: z
							.array(
								z.object({
									targetId: SnowflakeIdSchema,
									step: z.string().regex(/^(?:route:\d{1,20}:[1-5]|site:[1-5])$/),
								}),
							)
							.min(1)
							.max(500),
					}),
				},
			},
		},
	},
	responses: {
		200: {
			description: "Batch results",
			content: {
				"application/json": {
					schema: z.object({
						results: z.array(
							z.object({
								targetId: SnowflakeIdSchema,
								step: z.string(),
								ok: z.boolean(),
								jobId: z.string().nullable(),
							}),
						),
					}),
				},
			},
		},
	},
});

const getEscalationStepsRoute = createRoute({
	method: "get",
	path: "/api/operator/escalation-steps",
	operationId: "operatorListEscalationSteps",
	tags: ["Operator: Approvals"],
	summary: "List manual escalation events requiring operator resolution.",
	responses: {
		200: {
			description: "Escalation events",
			content: {
				"application/json": {
					schema: z.object({
						items: z.array(
							z.object({
								id: SnowflakeIdSchema,
								reportId: SnowflakeIdSchema,
								eventType: z.string(),
								data: z.record(z.string(), z.unknown()),
								createdAt: z.string(),
							}),
						),
					}),
				},
			},
		},
	},
});

const resolveEscalationStepsRoute = createRoute({
	method: "post",
	path: "/api/operator/escalation-steps",
	operationId: "operatorResolveEscalationSteps",
	tags: ["Operator: Approvals"],
	summary: "Mark manual escalation events as filed or dismissed.",
	request: {
		body: {
			required: true,
			content: {
				"application/json": {
					schema: z.object({
						resolution: z.enum(["filed", "dismissed"]),
						eventIds: z.array(SnowflakeIdSchema).min(1).max(500),
					}),
				},
			},
		},
	},
	responses: {
		200: {
			description: "Resolution results",
			content: {
				"application/json": {
					schema: z.object({
						results: z.array(z.object({ eventId: SnowflakeIdSchema, ok: z.boolean() })),
					}),
				},
			},
		},
	},
});

const getMalwareProofRoute = createRoute({
	method: "get",
	path: "/api/operator/malware-proof/{reportId}",
	operationId: "operatorGetMalwareProof",
	tags: ["Operator: Approvals"],
	summary: "Inspect malware proof status and audit events for a report.",
	request: { params: z.object({ reportId: SnowflakeIdSchema }) },
	responses: {
		200: {
			description: "Malware proof status",
			content: {
				"application/json": {
					schema: z.object({
						reportId: SnowflakeIdSchema,
						status: z.string(),
						events: z.array(z.object({ id: SnowflakeIdSchema, eventType: z.string(), createdAt: z.string() })),
					}),
				},
			},
		},
		404: { description: "Report not found", content: { "application/json": { schema: ErrorResponseSchema } } },
	},
});

const reviewMalwareProofRoute = createRoute({
	method: "post",
	path: "/api/operator/malware-proof/{reportId}",
	operationId: "operatorReviewMalwareProof",
	tags: ["Operator: Approvals"],
	summary:
		"Approve or reject malware proof for a report, queuing check_malware_proof or resolve_report on PRIORITY_QUEUE.",
	request: {
		params: z.object({ reportId: SnowflakeIdSchema }),
		body: {
			required: true,
			content: {
				"application/json": {
					schema: z.object({
						decision: z.enum(["approve", "reject", "recheck"]),
						note: z.string().max(1000).optional(),
					}),
				},
			},
		},
	},
	responses: {
		200: {
			description: "Decision recorded",
			content: {
				"application/json": {
					schema: z.object({ ok: z.literal(true), reportId: SnowflakeIdSchema, status: z.string() }),
				},
			},
		},
		404: { description: "Report not found", content: { "application/json": { schema: ErrorResponseSchema } } },
	},
});

export function createOperatorApprovalsRouter(): OpenAPIHono<ApiAppEnv> {
	const router = new OpenAPIHono<ApiAppEnv>();

	router.openapi(getDraftedMailRoute, async (c) => {
		const { routeId } = c.req.valid("param");
		const parsedId = parseId(routeId);
		if (parsedId === undefined) return c.json({ error: "Route not found.", code: "NOT_FOUND" }, 404);
		const runtime = c.get("runtime");
		const [route] = await runtime.db
			.select()
			.from(abuseProviderRoutes)
			.where(eq(abuseProviderRoutes.id, parsedId))
			.limit(1);
		if (!route) return c.json({ error: "Route not found.", code: "NOT_FOUND" }, 404);

		return c.json(
			{
				routeId: route.id.toString(),
				reportId: route.reportId.toString(),
				providerDisplayName: route.providerDisplayName,
				verifiedEmail: route.verifiedEmail ?? null,
				status: route.status,
				draft: (route.resolutionSnapshot ?? {}) as Record<string, unknown>,
			},
			200,
		);
	});

	router.openapi(actDraftedMailRoute, async (c) => {
		const { routeId } = c.req.valid("param");
		const parsedId = parseId(routeId);
		if (parsedId === undefined) return c.json({ error: "Route not found.", code: "NOT_FOUND" }, 404);
		const body = c.req.valid("json");
		const runtime = c.get("runtime");

		const targetStatus = body.action === "approve" ? "queued" : "discarded";
		const cas = await runtime.repos.abuse.transitionRouteStatus({
			routeId: parsedId,
			fromStatuses: ["awaiting_approval"],
			toStatus: targetStatus,
		});

		if (!cas.transitioned) {
			if (cas.currentStatus === null) {
				return c.json({ error: "Route not found.", code: "NOT_FOUND" }, 404);
			}
			return c.json(
				{ error: `Route cannot be ${body.action}d from status '${cas.currentStatus}'.`, code: "CONFLICT" },
				409,
			);
		}

		let jobId: string | null = null;
		if (body.action === "approve") {
			const job = await runtime.repos.abuse.enqueueJob({
				jobType: "send_email",
				reportId: cas.row.reportId,
				routeId: cas.row.id,
				payload: {
					...(body.subject ? { subjectOverride: body.subject } : {}),
					...(body.body ? { bodyOverride: body.body } : {}),
				},
				dedupeKey: `send_email:${cas.row.id.toString()}`,
			});
			jobId = job.id.toString();
			await runtime.enqueueJob?.({
				jobId,
				jobType: "send_email",
				tier: tierForJobType("send_email"),
				reportId: cas.row.reportId.toString(),
				routeId: cas.row.id.toString(),
			});
		}

		await runtime.repos.abuse.appendEvent({
			reportId: cas.row.reportId,
			routeId: cas.row.id,
			eventType: body.action === "approve" ? "route.approved" : "route.discarded",
			data: { reason: body.reason ?? null, hasSubjectOverride: Boolean(body.subject) },
		});

		return c.json({ ok: true as const, routeId, status: targetStatus, jobId }, 200);
	});

	router.openapi(getEscalationPlanRoute, async (c) => {
		const runtime = c.get("runtime");
		const rows = await runtime.db.select().from(abuseTargets).orderBy(desc(abuseTargets.createdAt)).limit(100);
		return c.json(
			{
				items: rows.map((t) => ({
					targetId: t.id.toString(),
					reportId: t.reportId.toString(),
					normalizedTarget: t.normalizedTarget,
					status: t.resolutionStatus,
				})),
			},
			200,
		);
	});

	router.openapi(actEscalationPlanRoute, async (c) => {
		const body = c.req.valid("json");
		const runtime = c.get("runtime");
		const results: Array<{ targetId: string; step: string; ok: boolean; jobId: string | null }> = [];

		for (const item of body.steps) {
			const targetId = parseId(item.targetId);
			if (targetId === undefined) {
				results.push({ targetId: item.targetId, step: item.step, ok: false, jobId: null });
				continue;
			}
			const [target] = await runtime.db.select().from(abuseTargets).where(eq(abuseTargets.id, targetId)).limit(1);
			if (!target) {
				results.push({ targetId: item.targetId, step: item.step, ok: false, jobId: null });
				continue;
			}
			let jobId: string | null = null;
			if (body.action === "send_now") {
				const job = await runtime.repos.abuse.enqueueJob({
					jobType: "escalate_target",
					reportId: target.reportId,
					payload: { targetId: item.targetId, step: item.step },
					dedupeKey: `escalate_target:${item.targetId}:${item.step}:${generateId().toString()}`,
				});
				jobId = job.id.toString();
				await runtime.enqueueJob?.({
					jobId,
					jobType: "escalate_target",
					tier: tierForJobType("escalate_target"),
					reportId: target.reportId.toString(),
				});
			}
			await runtime.repos.abuse.appendEvent({
				reportId: target.reportId,
				targetId: target.id,
				eventType: body.action === "send_now" ? "escalation.triggered" : "escalation.skipped",
				data: { step: item.step },
			});
			results.push({ targetId: item.targetId, step: item.step, ok: true, jobId });
		}

		return c.json({ results }, 200);
	});

	router.openapi(getEscalationStepsRoute, async (c) => {
		const runtime = c.get("runtime");
		const rows = await runtime.db.select().from(abuseEvents).orderBy(desc(abuseEvents.createdAt)).limit(100);
		const filtered = rows.filter((e) => e.eventType.startsWith("escalation."));
		return c.json(
			{
				items: filtered.map((e) => ({
					id: e.id.toString(),
					reportId: e.reportId.toString(),
					eventType: e.eventType,
					data: (e.data ?? {}) as Record<string, unknown>,
					createdAt: e.createdAt.toISOString(),
				})),
			},
			200,
		);
	});

	router.openapi(resolveEscalationStepsRoute, async (c) => {
		const body = c.req.valid("json");
		const runtime = c.get("runtime");
		const results: Array<{ eventId: string; ok: boolean }> = [];
		for (const rawId of body.eventIds) {
			const eventId = parseId(rawId);
			if (eventId === undefined) {
				results.push({ eventId: rawId, ok: false });
				continue;
			}
			const [ev] = await runtime.db.select().from(abuseEvents).where(eq(abuseEvents.id, eventId)).limit(1);
			if (!ev) {
				results.push({ eventId: rawId, ok: false });
				continue;
			}
			await runtime.repos.abuse.appendEvent({
				reportId: ev.reportId,
				targetId: ev.targetId ?? undefined,
				routeId: ev.routeId ?? undefined,
				eventType: `escalation.${body.resolution}`,
				data: { resolvedEventId: rawId },
			});
			results.push({ eventId: rawId, ok: true });
		}
		return c.json({ results }, 200);
	});

	router.openapi(getMalwareProofRoute, async (c) => {
		const { reportId } = c.req.valid("param");
		const parsedId = parseId(reportId);
		if (parsedId === undefined) return c.json({ error: "Report not found.", code: "NOT_FOUND" }, 404);
		const runtime = c.get("runtime");
		const report = await runtime.repos.abuse.getReport(parsedId);
		if (!report) return c.json({ error: "Report not found.", code: "NOT_FOUND" }, 404);
		const events = await runtime.repos.abuse.listEvents(parsedId);
		return c.json(
			{
				reportId,
				status: report.status,
				events: events.map((e) => ({
					id: e.id.toString(),
					eventType: e.eventType,
					createdAt: e.createdAt.toISOString(),
				})),
			},
			200,
		);
	});

	router.openapi(reviewMalwareProofRoute, async (c) => {
		const { reportId } = c.req.valid("param");
		const parsedId = parseId(reportId);
		if (parsedId === undefined) return c.json({ error: "Report not found.", code: "NOT_FOUND" }, 404);
		const body = c.req.valid("json");
		const runtime = c.get("runtime");
		const report = await runtime.repos.abuse.getReport(parsedId);
		if (!report) return c.json({ error: "Report not found.", code: "NOT_FOUND" }, 404);

		const nextStatus = body.decision === "reject" ? "insufficient_evidence" : "accepted";
		await runtime.repos.abuse.transitionReportStatus({
			reportId: parsedId,
			fromStatuses: [report.status],
			toStatus: nextStatus,
		});

		const jobType = body.decision === "recheck" ? "check_malware_proof" : "resolve_report";
		if (body.decision !== "reject") {
			const job = await runtime.repos.abuse.enqueueJob({
				jobType,
				reportId: parsedId,
				payload: { decision: body.decision, note: body.note ?? null },
				dedupeKey: `${jobType}:${reportId}:${generateId().toString()}`,
			});
			await runtime.enqueueJob?.({
				jobId: job.id.toString(),
				jobType,
				tier: tierForJobType(jobType),
				reportId,
			});
		}

		await runtime.repos.abuse.appendEvent({
			reportId: parsedId,
			eventType: `malware_proof.${body.decision}`,
			data: { note: body.note ?? null },
		});

		return c.json({ ok: true as const, reportId, status: nextStatus }, 200);
	});

	return router;
}
