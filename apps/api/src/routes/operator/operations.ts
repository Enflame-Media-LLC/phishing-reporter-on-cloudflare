import { createRoute, OpenAPIHono, z } from "@hono/zod-openapi";
import { abuseReports, jobs, retractedSiteGroups, submissionRetries } from "@phishing/db";
import { generateId, parseId, tierForJobType } from "@phishing/shared";
import { and, desc, eq } from "drizzle-orm";
import type { ApiAppEnv } from "../../types";
import { ErrorResponseSchema, SnowflakeIdSchema } from "../schemas";

const WatchItemSchema = z
	.object({
		id: SnowflakeIdSchema,
		url: z.string(),
		note: z.string().nullable(),
		intervalHours: z.number(),
		doorway: z.boolean(),
		status: z.string(),
		nextAttemptAt: z.string(),
	})
	.openapi("OperatorRedirectorWatch");

const listRetriesRoute = createRoute({
	method: "get",
	path: "/api/operator/retries",
	operationId: "operatorListRetries",
	tags: ["Operator: Operations"],
	summary: "List recent submission retry records.",
	responses: {
		200: {
			description: "Retry history",
			content: {
				"application/json": {
					schema: z.object({
						items: z.array(
							z.object({
								id: SnowflakeIdSchema,
								submissionId: SnowflakeIdSchema,
								fromStatus: z.string(),
								trigger: z.string(),
								createdAt: z.string(),
							}),
						),
					}),
				},
			},
		},
	},
});

const triggerRetryRoute = createRoute({
	method: "post",
	path: "/api/operator/retries",
	operationId: "operatorTriggerRetry",
	tags: ["Operator: Operations"],
	summary: "Force-retry one or more submissions from the operator console.",
	request: {
		body: {
			required: true,
			content: {
				"application/json": { schema: z.object({ submissionIds: z.array(SnowflakeIdSchema).min(1).max(100) }) },
			},
		},
	},
	responses: {
		202: {
			description: "Retries queued",
			content: { "application/json": { schema: z.object({ queuedIds: z.array(SnowflakeIdSchema) }) } },
		},
	},
});

const listRetractedRoute = createRoute({
	method: "get",
	path: "/api/operator/retracted-site-groups",
	operationId: "operatorListRetractedSiteGroups",
	tags: ["Operator: Operations"],
	summary: "List false-positive retracted site groups.",
	responses: {
		200: {
			description: "Retracted site groups",
			content: {
				"application/json": {
					schema: z.object({
						items: z.array(
							z.object({
								siteGroup: z.string(),
								submissionId: SnowflakeIdSchema,
								reason: z.string(),
								createdAt: z.string(),
							}),
						),
					}),
				},
			},
		},
	},
});

const unRetractSiteGroupRoute = createRoute({
	method: "post",
	path: "/api/operator/retracted-site-groups",
	operationId: "operatorManageRetractedSiteGroup",
	tags: ["Operator: Operations"],
	summary: "Remove a site group from the retracted false-positive suppression list.",
	request: {
		body: {
			required: true,
			content: {
				"application/json": {
					schema: z.object({
						action: z.enum(["remove"]),
						siteGroup: z.string().min(1).max(253),
					}),
				},
			},
		},
	},
	responses: {
		200: { description: "Updated", content: { "application/json": { schema: z.object({ ok: z.literal(true) }) } } },
	},
});

const retractSubmissionRoute = createRoute({
	method: "post",
	path: "/api/operator/submissions/{id}/retraction",
	operationId: "operatorRetractSubmission",
	tags: ["Operator: Operations"],
	summary: "Retract a false-positive submission, suppress its site group, and cancel pending non-passive jobs.",
	request: {
		params: z.object({ id: SnowflakeIdSchema }),
		body: {
			required: true,
			content: { "application/json": { schema: z.object({ reason: z.string().min(3).max(1000) }) } },
		},
	},
	responses: {
		200: {
			description: "Submission retracted",
			content: {
				"application/json": {
					schema: z.object({
						ok: z.literal(true),
						submissionId: SnowflakeIdSchema,
						siteGroup: z.string().nullable(),
						canceledJobs: z.number().int(),
					}),
				},
			},
		},
		404: { description: "Submission not found", content: { "application/json": { schema: ErrorResponseSchema } } },
	},
});

const listWatchesRoute = createRoute({
	method: "get",
	path: "/api/operator/watches",
	operationId: "operatorListWatches",
	tags: ["Operator: Operations"],
	summary: "List active redirector watches.",
	responses: {
		200: {
			description: "Watches",
			content: { "application/json": { schema: z.object({ watches: z.array(WatchItemSchema) }) } },
		},
	},
});

const createWatchRoute = createRoute({
	method: "post",
	path: "/api/operator/watches",
	operationId: "operatorCreateWatch",
	tags: ["Operator: Operations"],
	summary: "Create a redirector watch job scheduled on BULK_QUEUE.",
	request: {
		body: {
			required: true,
			content: {
				"application/json": {
					schema: z.object({
						url: z.string().url(),
						note: z.string().max(1000).optional(),
						intervalHours: z.number().min(1).max(168).default(6),
						doorway: z.boolean().default(false),
					}),
				},
			},
		},
	},
	responses: {
		201: { description: "Watch created", content: { "application/json": { schema: WatchItemSchema } } },
	},
});

const patchWatchRoute = createRoute({
	method: "patch",
	path: "/api/operator/watches/{id}",
	operationId: "operatorUpdateWatch",
	tags: ["Operator: Operations"],
	summary: "Update a redirector watch's note, interval, or doorway flag.",
	request: {
		params: z.object({ id: SnowflakeIdSchema }),
		body: {
			required: true,
			content: {
				"application/json": {
					schema: z.object({
						note: z.string().max(1000).nullable().optional(),
						intervalHours: z.number().min(1).max(168).optional(),
						doorway: z.boolean().optional(),
					}),
				},
			},
		},
	},
	responses: {
		200: { description: "Watch updated", content: { "application/json": { schema: WatchItemSchema } } },
		404: { description: "Watch not found", content: { "application/json": { schema: ErrorResponseSchema } } },
	},
});

const deleteWatchRoute = createRoute({
	method: "delete",
	path: "/api/operator/watches/{id}",
	operationId: "operatorDeleteWatch",
	tags: ["Operator: Operations"],
	summary: "Remove an active redirector watch.",
	request: { params: z.object({ id: SnowflakeIdSchema }) },
	responses: {
		200: {
			description: "Watch deleted",
			content: { "application/json": { schema: z.object({ ok: z.literal(true) }) } },
		},
		404: { description: "Watch not found", content: { "application/json": { schema: ErrorResponseSchema } } },
	},
});

function formatWatchRow(row: typeof jobs.$inferSelect) {
	const payload = (row.payload ?? {}) as {
		url?: string;
		note?: string | null;
		intervalHours?: number;
		doorway?: boolean;
	};
	return {
		id: row.id.toString(),
		url: payload.url ?? "",
		note: payload.note ?? null,
		intervalHours: payload.intervalHours ?? 6,
		doorway: Boolean(payload.doorway),
		status: row.status,
		nextAttemptAt: row.nextAttemptAt.toISOString(),
	};
}

export function createOperatorOperationsRouter(): OpenAPIHono<ApiAppEnv> {
	const router = new OpenAPIHono<ApiAppEnv>();

	router.openapi(listRetriesRoute, async (c) => {
		const runtime = c.get("runtime");
		const rows = await runtime.db
			.select()
			.from(submissionRetries)
			.orderBy(desc(submissionRetries.createdAt))
			.limit(100);
		return c.json(
			{
				items: rows.map((r) => ({
					id: r.id.toString(),
					submissionId: r.submissionId.toString(),
					fromStatus: r.fromStatus,
					trigger: r.trigger,
					createdAt: r.createdAt.toISOString(),
				})),
			},
			200,
		);
	});

	router.openapi(triggerRetryRoute, async (c) => {
		const { submissionIds } = c.req.valid("json");
		const runtime = c.get("runtime");
		const queuedIds: string[] = [];

		for (const rawId of submissionIds) {
			const subId = parseId(rawId);
			if (subId === undefined) continue;
			const sub = await runtime.repos.submissions.get(subId);
			if (!sub) continue;

			await runtime.repos.submissionRetries.record({
				submissionId: subId,
				fromStatus: sub.status,
				previousInfo: sub.info ?? null,
				trigger: "manual",
			});
			await runtime.repos.submissions.update(subId, { status: "queued", info: null });

			const jobType = sub.kind === "website" ? "visit_website" : "analyze_email";
			const job = await runtime.repos.abuse.enqueueJob({
				jobType,
				payload: { submissionId: rawId, operatorRetry: true },
				dedupeKey: `${jobType}:op-retry:${rawId}:${generateId().toString()}`,
			});
			await runtime.enqueueJob?.({
				jobId: job.id.toString(),
				jobType,
				tier: tierForJobType(jobType),
				submissionId: rawId,
			});
			queuedIds.push(rawId);
		}

		return c.json({ queuedIds }, 202);
	});

	router.openapi(listRetractedRoute, async (c) => {
		const rows = await c
			.get("runtime")
			.db.select()
			.from(retractedSiteGroups)
			.orderBy(desc(retractedSiteGroups.createdAt))
			.limit(200);
		return c.json(
			{
				items: rows.map((r) => ({
					siteGroup: r.siteGroup,
					submissionId: r.submissionId.toString(),
					reason: r.reason,
					createdAt: r.createdAt.toISOString(),
				})),
			},
			200,
		);
	});

	router.openapi(unRetractSiteGroupRoute, async (c) => {
		const { siteGroup } = c.req.valid("json");
		await c
			.get("runtime")
			.db.delete(retractedSiteGroups)
			.where(eq(retractedSiteGroups.siteGroup, siteGroup.trim().toLowerCase()));
		return c.json({ ok: true as const }, 200);
	});

	router.openapi(retractSubmissionRoute, async (c) => {
		const { id } = c.req.valid("param");
		const submissionId = parseId(id);
		if (submissionId === undefined) return c.json({ error: "Submission not found.", code: "NOT_FOUND" }, 404);
		const { reason } = c.req.valid("json");
		const runtime = c.get("runtime");

		const sub = await runtime.repos.submissions.get(submissionId);
		if (!sub) return c.json({ error: "Submission not found.", code: "NOT_FOUND" }, 404);

		const now = new Date();
		await runtime.repos.submissions.update(submissionId, {
			status: "retracted",
			info: reason,
			verdictOverride: { verdict: "benign", reason, at: now.toISOString() },
		});

		if (sub.siteGroup) {
			await runtime.repos.abuse.retractSiteGroup({
				siteGroup: sub.siteGroup,
				submissionId,
				reason,
				now,
			});
		}

		const linkedReports = await runtime.db
			.select()
			.from(abuseReports)
			.where(eq(abuseReports.submissionId, submissionId));

		let canceledJobs = 0;
		for (const report of linkedReports) {
			await runtime.repos.abuse.transitionReportStatus({
				reportId: report.id,
				fromStatuses: [report.status],
				toStatus: "canceled",
				now,
			});
			const canceled = await runtime.db
				.update(jobs)
				.set({ status: "failed", lastError: "canceled_by_retraction", updatedAt: now })
				.where(and(eq(jobs.reportId, report.id), eq(jobs.status, "queued")))
				.returning({ id: jobs.id });
			canceledJobs += canceled.length;

			await runtime.repos.abuse.appendEvent({
				reportId: report.id,
				eventType: "submission.retracted",
				data: { submissionId: id, siteGroup: sub.siteGroup ?? null, reason },
				now,
			});
		}

		return c.json({ ok: true as const, submissionId: id, siteGroup: sub.siteGroup ?? null, canceledJobs }, 200);
	});

	router.openapi(listWatchesRoute, async (c) => {
		const rows = await c
			.get("runtime")
			.db.select()
			.from(jobs)
			.where(eq(jobs.jobType, "watch_redirector"))
			.orderBy(desc(jobs.createdAt))
			.limit(200);
		return c.json({ watches: rows.map(formatWatchRow) }, 200);
	});

	router.openapi(createWatchRoute, async (c) => {
		const body = c.req.valid("json");
		const runtime = c.get("runtime");
		const job = await runtime.repos.abuse.enqueueJob({
			jobType: "watch_redirector",
			payload: {
				url: body.url,
				note: body.note ?? null,
				intervalHours: body.intervalHours,
				doorway: body.doorway,
			},
			dedupeKey: `watch_redirector:${body.url}:${generateId().toString()}`,
		});
		await runtime.enqueueJob?.({
			jobId: job.id.toString(),
			jobType: "watch_redirector",
			tier: tierForJobType("watch_redirector"),
		});
		return c.json(formatWatchRow(job), 201);
	});

	router.openapi(patchWatchRoute, async (c) => {
		const { id } = c.req.valid("param");
		const watchId = parseId(id);
		if (watchId === undefined) return c.json({ error: "Watch not found.", code: "NOT_FOUND" }, 404);
		const patch = c.req.valid("json");
		const runtime = c.get("runtime");
		const existing = await runtime.repos.abuse.getJob(watchId);
		if (!existing || existing.jobType !== "watch_redirector") {
			return c.json({ error: "Watch not found.", code: "NOT_FOUND" }, 404);
		}

		const prevPayload = (existing.payload ?? {}) as Record<string, unknown>;
		const nextPayload = {
			...prevPayload,
			...(patch.note !== undefined ? { note: patch.note } : {}),
			...(patch.intervalHours !== undefined ? { intervalHours: patch.intervalHours } : {}),
			...(patch.doorway !== undefined ? { doorway: patch.doorway } : {}),
		};

		const [updated] = await runtime.db
			.update(jobs)
			.set({ payload: nextPayload, updatedAt: new Date() })
			.where(eq(jobs.id, watchId))
			.returning();

		return c.json(formatWatchRow(updated!), 200);
	});

	router.openapi(deleteWatchRoute, async (c) => {
		const { id } = c.req.valid("param");
		const watchId = parseId(id);
		if (watchId === undefined) return c.json({ error: "Watch not found.", code: "NOT_FOUND" }, 404);
		const deleted = await c
			.get("runtime")
			.db.delete(jobs)
			.where(and(eq(jobs.id, watchId), eq(jobs.jobType, "watch_redirector")))
			.returning({ id: jobs.id });
		if (deleted.length === 0) return c.json({ error: "Watch not found.", code: "NOT_FOUND" }, 404);
		return c.json({ ok: true as const }, 200);
	});

	return router;
}
