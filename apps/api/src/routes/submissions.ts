import { createRoute, OpenAPIHono, z } from "@hono/zod-openapi";
import { hmacSha256Base64Url, sha256Hex } from "@phishing/core";
import { deriveSiteGroup } from "@phishing/core/domain/website";
import { type SubmissionKind, type SubmissionStatus, abuseReports } from "@phishing/db";
import { generateId, isId, parseId, tierForJobType } from "@phishing/shared";
import { eq } from "drizzle-orm";
import { enforceRateLimit, getClientIp, verifyTurnstileIfConfigured } from "../middleware/rate_limit";
import type { ApiAppEnv } from "../types";
import { ErrorResponseSchema, isoDate, SnowflakeIdSchema, withoutBackendSecrets } from "./schemas";

export const MAX_EML_BYTES = 25 * 1024 * 1024; // 25 MiB

const WebsiteSubmissionBodySchema = z
	.object({
		url: z.string().min(4).max(2048),
		notes: z.string().max(4000).optional(),
		turnstileToken: z.string().optional(),
		idempotencyKey: z.string().min(4).max(128).optional(),
	})
	.openapi("CreateWebsiteSubmissionRequest");

const SubmissionCreatedSchema = z
	.object({
		id: SnowflakeIdSchema,
		kind: z.enum(["website", "email"]),
		status: z.string(),
		siteGroup: z.string().nullable(),
		title: z.string().nullable(),
		deduplicated: z.boolean(),
	})
	.openapi("SubmissionCreatedResponse");

const SubmissionTileSchema = z
	.object({
		id: SnowflakeIdSchema,
		kind: z.enum(["website", "email"]),
		status: z.string(),
		siteGroup: z.string().nullable(),
		title: z.string().nullable(),
		createdAt: z.string(),
	})
	.openapi("SubmissionTile");

const SubmissionListResponseSchema = z
	.object({
		items: z.array(SubmissionTileSchema),
		counts: z.record(z.string(), z.number().int()),
	})
	.openapi("SubmissionListResponse");

const SubmissionDetailResponseSchema = z
	.object({
		id: SnowflakeIdSchema,
		kind: z.enum(["website", "email"]),
		status: z.string(),
		siteGroup: z.string().nullable(),
		title: z.string().nullable(),
		info: z.string().nullable(),
		data: z.record(z.string(), z.unknown()),
		createdAt: z.string(),
		updatedAt: z.string(),
		artifacts: z.array(
			z.object({
				id: SnowflakeIdSchema,
				kind: z.string(),
				name: z.string().nullable(),
				mimeType: z.string().nullable(),
				size: z.number().int(),
				createdAt: z.string(),
			}),
		),
		reportIds: z.array(SnowflakeIdSchema),
	})
	.openapi("SubmissionDetailResponse");

const RetryResponseSchema = z
	.object({
		ok: z.literal(true),
		submissionId: SnowflakeIdSchema,
		status: z.literal("queued"),
	})
	.openapi("RetrySubmissionResponse");

async function readStreamWithLimit(
	body: ReadableStream<Uint8Array> | null,
	maxBytes: number,
): Promise<{ ok: true; bytes: Uint8Array } | { ok: false }> {
	if (!body) return { ok: true, bytes: new Uint8Array(0) };
	const reader = body.getReader();
	const chunks: Uint8Array[] = [];
	let total = 0;

	try {
		while (true) {
			const { done, value } = await reader.read();
			if (done) break;
			if (!value) continue;
			total += value.byteLength;
			if (total > maxBytes) {
				await reader.cancel("Payload exceeds 25 MiB limit");
				return { ok: false };
			}
			chunks.push(value);
		}
	} finally {
		reader.releaseLock();
	}

	const merged = new Uint8Array(total);
	let offset = 0;
	for (const chunk of chunks) {
		merged.set(chunk, offset);
		offset += chunk.byteLength;
	}
	return { ok: true, bytes: merged };
}

function extractEmailHeader(rawText: string, headerName: string): string | undefined {
	const regex = new RegExp(`^${headerName}:\\s*(.+)$`, "im");
	const match = rawText.match(regex);
	return match?.[1]?.trim().slice(0, 240);
}

const createWebsiteRoute = createRoute({
	method: "post",
	path: "/api/submissions/website",
	operationId: "createWebsiteSubmission",
	tags: ["Submissions"],
	summary: "Submit a suspicious website URL for automated analysis.",
	request: {
		body: {
			required: true,
			content: { "application/json": { schema: WebsiteSubmissionBodySchema } },
		},
	},
	responses: {
		201: { description: "Submission accepted", content: { "application/json": { schema: SubmissionCreatedSchema } } },
		400: { description: "Invalid URL", content: { "application/json": { schema: ErrorResponseSchema } } },
		403: {
			description: "Turnstile verification failed",
			content: { "application/json": { schema: ErrorResponseSchema } },
		},
		429: { description: "Rate limited", content: { "application/json": { schema: ErrorResponseSchema } } },
	},
});

const createEmailRoute = createRoute({
	method: "post",
	path: "/api/submissions/email",
	operationId: "createEmailSubmission",
	tags: ["Submissions"],
	summary: "Upload a raw .eml message (up to 25 MiB) for phishing analysis.",
	request: {
		body: {
			required: true,
			content: {
				"message/rfc822": { schema: z.string().openapi({ format: "binary" }) },
				"application/octet-stream": { schema: z.string().openapi({ format: "binary" }) },
			},
		},
	},
	responses: {
		201: {
			description: "Email submission accepted",
			content: { "application/json": { schema: SubmissionCreatedSchema } },
		},
		400: { description: "Empty or invalid upload", content: { "application/json": { schema: ErrorResponseSchema } } },
		403: {
			description: "Turnstile verification failed",
			content: { "application/json": { schema: ErrorResponseSchema } },
		},
		413: { description: "Payload exceeds 25 MiB", content: { "application/json": { schema: ErrorResponseSchema } } },
		429: { description: "Rate limited", content: { "application/json": { schema: ErrorResponseSchema } } },
	},
});

const retrySubmissionRoute = createRoute({
	method: "post",
	path: "/api/submissions/{id}/retry",
	operationId: "retrySubmission",
	tags: ["Submissions"],
	summary: "Queue a retry for an existing submission.",
	request: {
		params: z.object({ id: SnowflakeIdSchema }),
	},
	responses: {
		202: { description: "Retry queued", content: { "application/json": { schema: RetryResponseSchema } } },
		404: { description: "Submission not found", content: { "application/json": { schema: ErrorResponseSchema } } },
		429: { description: "Rate limited", content: { "application/json": { schema: ErrorResponseSchema } } },
	},
});

const listSubmissionsRoute = createRoute({
	method: "get",
	path: "/api/submissions",
	operationId: "listSubmissions",
	tags: ["Submissions"],
	summary: "List recent public submissions.",
	request: {
		query: z.object({
			status: z.string().optional(),
			kind: z.enum(["website", "email"]).optional(),
			siteGroup: z.string().optional(),
			limit: z.coerce.number().int().min(1).max(200).optional(),
		}),
	},
	responses: {
		200: { description: "Submissions list", content: { "application/json": { schema: SubmissionListResponseSchema } } },
	},
});

const getSubmissionRoute = createRoute({
	method: "get",
	path: "/api/submissions/{id}",
	operationId: "getSubmission",
	tags: ["Submissions"],
	summary: "Get sanitized detail for a submission.",
	request: {
		params: z.object({ id: SnowflakeIdSchema }),
	},
	responses: {
		200: {
			description: "Submission detail",
			content: { "application/json": { schema: SubmissionDetailResponseSchema } },
		},
		404: { description: "Submission not found", content: { "application/json": { schema: ErrorResponseSchema } } },
	},
});

export function createSubmissionsRouter(): OpenAPIHono<ApiAppEnv> {
	const router = new OpenAPIHono<ApiAppEnv>();

	router.openapi(createWebsiteRoute, async (c) => {
		const limited = await enforceRateLimit(c, c.env.SUBMISSION_RATE_LIMITER, "submission");
		if (limited) return limited as never;

		const body = c.req.valid("json");
		const turnstileErr = await verifyTurnstileIfConfigured(
			c,
			body.turnstileToken ?? c.req.header("cf-turnstile-response"),
		);
		if (turnstileErr) return turnstileErr as never;

		let normalizedUrl: string;
		try {
			const parsed = new URL(body.url.includes("://") ? body.url.trim() : `https://${body.url.trim()}`);
			if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
				return c.json({ error: "Only http:// and https:// URLs are supported.", code: "INVALID_URL" }, 400);
			}
			normalizedUrl = parsed.toString();
		} catch {
			return c.json({ error: "Invalid website URL.", code: "INVALID_URL" }, 400);
		}

		const runtime = c.get("runtime");
		const siteGroup = deriveSiteGroup(normalizedUrl);
		const secret = c.env.ABUSE_TRACKING_TOKEN_SECRET ?? "default-idempotency-key";
		const dedupeKey = body.idempotencyKey
			? `idem:${await hmacSha256Base64Url(secret, body.idempotencyKey)}`
			: `web:${await sha256Hex(`${normalizedUrl}:${generateId().toString()}`)}`;

		if (body.idempotencyKey) {
			const existingId = await runtime.repos.submissions.findIdByDedupeKey(dedupeKey);
			if (existingId !== undefined) {
				const existing = await runtime.repos.submissions.get(existingId);
				if (existing) {
					return c.json(
						{
							id: existing.id.toString(),
							kind: existing.kind,
							status: existing.status,
							siteGroup: existing.siteGroup ?? null,
							title: existing.title ?? null,
							deduplicated: true,
						},
						201,
					);
				}
			}
		}

		const created = await runtime.repos.submissions.create({
			kind: "website",
			source: "web",
			status: "queued",
			dedupeKey,
			siteGroup,
			reporterIp: getClientIp(c),
			reporterCountry: c.req.header("cf-ipcountry") ?? null,
			data: {
				kind: "website",
				website: { url: normalizedUrl, ...(body.notes ? { notes: body.notes } : {}) },
			},
		});

		const job = await runtime.repos.abuse.enqueueJob({
			jobType: "visit_website",
			payload: { submissionId: created.id.toString(), url: normalizedUrl },
			dedupeKey: `visit_website:${created.id.toString()}`,
		});

		await runtime.enqueueJob?.({
			jobId: job.id.toString(),
			jobType: "visit_website",
			tier: tierForJobType("visit_website"),
			submissionId: created.id.toString(),
		});

		return c.json(
			{
				id: created.id.toString(),
				kind: created.kind,
				status: created.status,
				siteGroup: created.siteGroup ?? null,
				title: created.title ?? null,
				deduplicated: false,
			},
			201,
		);
	});

	router.openapi(createEmailRoute, async (c) => {
		const limited = await enforceRateLimit(c, c.env.SUBMISSION_RATE_LIMITER, "submission");
		if (limited) return limited as never;

		const contentLengthHeader = c.req.header("content-length");
		if (contentLengthHeader) {
			const parsedLength = Number(contentLengthHeader);
			if (Number.isFinite(parsedLength) && parsedLength > MAX_EML_BYTES) {
				return c.json({ error: "Email upload exceeds the 25 MiB limit.", code: "PAYLOAD_TOO_LARGE" }, 413);
			}
		}

		const contentType = c.req.header("content-type")?.toLowerCase() ?? "";
		let rawEmlBytes: Uint8Array;
		let turnstileToken = c.req.header("cf-turnstile-response");
		let filename = "submission.eml";

		if (contentType.includes("multipart/form-data")) {
			const readRes = await readStreamWithLimit(c.req.raw.body, MAX_EML_BYTES + 64 * 1024);
			if (!readRes.ok) {
				return c.json({ error: "Email upload exceeds the 25 MiB limit.", code: "PAYLOAD_TOO_LARGE" }, 413);
			}
			const syntheticReq = new Request(c.req.url, {
				method: "POST",
				headers: { "content-type": c.req.header("content-type") ?? "multipart/form-data" },
				body: readRes.bytes,
			});
			const formData = await syntheticReq.formData();
			const fileField = formData.get("file");
			const tokenField = formData.get("turnstileToken");
			if (typeof tokenField === "string") turnstileToken = tokenField;
			if (!fileField || typeof fileField === "string") {
				return c.json({ error: "Missing .eml file upload.", code: "MISSING_FILE" }, 400);
			}
			if (fileField.size > MAX_EML_BYTES) {
				return c.json({ error: "Email upload exceeds the 25 MiB limit.", code: "PAYLOAD_TOO_LARGE" }, 413);
			}
			filename = fileField.name || filename;
			rawEmlBytes = new Uint8Array(await fileField.arrayBuffer());
		} else {
			const readRes = await readStreamWithLimit(c.req.raw.body, MAX_EML_BYTES);
			if (!readRes.ok) {
				return c.json({ error: "Email upload exceeds the 25 MiB limit.", code: "PAYLOAD_TOO_LARGE" }, 413);
			}
			rawEmlBytes = readRes.bytes;
		}

		const turnstileErr = await verifyTurnstileIfConfigured(c, turnstileToken);
		if (turnstileErr) return turnstileErr as never;

		if (rawEmlBytes.byteLength === 0) {
			return c.json({ error: "Uploaded email payload is empty.", code: "EMPTY_PAYLOAD" }, 400);
		}

		const runtime = c.get("runtime");
		const headerPreview = new TextDecoder().decode(rawEmlBytes.subarray(0, Math.min(rawEmlBytes.byteLength, 16_384)));
		const subject = extractEmailHeader(headerPreview, "Subject") ?? filename;
		const from = extractEmailHeader(headerPreview, "From");
		const digest = await sha256Hex(rawEmlBytes);
		const dedupeKey = `eml:${digest}:${generateId().toString()}`;

		const created = await runtime.repos.submissions.create({
			kind: "email",
			source: "web_upload",
			status: "queued",
			dedupeKey,
			title: subject,
			reporterIp: getClientIp(c),
			reporterCountry: c.req.header("cf-ipcountry") ?? null,
			data: {
				kind: "email",
				email: {
					subject,
					...(from ? { from } : {}),
					sizeBytes: rawEmlBytes.byteLength,
				},
			},
		});

		await runtime.repos.artifacts.saveBytes({
			submissionId: created.id,
			kind: "raw_email",
			name: filename,
			mimeType: "message/rfc822",
			bytes: rawEmlBytes,
		});

		const job = await runtime.repos.abuse.enqueueJob({
			jobType: "analyze_email",
			payload: { submissionId: created.id.toString() },
			dedupeKey: `analyze_email:${created.id.toString()}`,
		});

		await runtime.enqueueJob?.({
			jobId: job.id.toString(),
			jobType: "analyze_email",
			tier: tierForJobType("analyze_email"),
			submissionId: created.id.toString(),
		});

		return c.json(
			{
				id: created.id.toString(),
				kind: created.kind,
				status: created.status,
				siteGroup: created.siteGroup ?? null,
				title: created.title ?? null,
				deduplicated: false,
			},
			201,
		);
	});

	router.openapi(retrySubmissionRoute, async (c) => {
		const limited = await enforceRateLimit(c, c.env.SUBMISSION_RATE_LIMITER, "submission");
		if (limited) return limited as never;

		const { id } = c.req.valid("param");
		const submissionId = parseId(id);
		if (submissionId === undefined) {
			return c.json({ error: "Submission not found.", code: "NOT_FOUND" }, 404);
		}
		const runtime = c.get("runtime");
		const submission = await runtime.repos.submissions.get(submissionId);
		if (!submission) {
			return c.json({ error: "Submission not found.", code: "NOT_FOUND" }, 404);
		}

		await runtime.repos.submissionRetries.record({
			submissionId,
			fromStatus: submission.status,
			previousInfo: submission.info ?? null,
			trigger: "manual",
		});
		await runtime.repos.submissions.update(submissionId, { status: "queued", info: null });

		const jobType = submission.kind === "website" ? "visit_website" : "analyze_email";
		const job = await runtime.repos.abuse.enqueueJob({
			jobType,
			payload: { submissionId: submissionId.toString(), retry: true },
			dedupeKey: `${jobType}:retry:${submissionId.toString()}:${generateId().toString()}`,
		});

		await runtime.enqueueJob?.({
			jobId: job.id.toString(),
			jobType,
			tier: tierForJobType(jobType),
			submissionId: submissionId.toString(),
		});

		return c.json({ ok: true as const, submissionId: submissionId.toString(), status: "queued" as const }, 202);
	});

	router.openapi(listSubmissionsRoute, async (c) => {
		const query = c.req.valid("query");
		const runtime = c.get("runtime");
		const [tiles, counts] = await Promise.all([
			runtime.repos.submissions.listTiles({
				status: query.status as SubmissionStatus | undefined,
				kind: query.kind as SubmissionKind | undefined,
				siteGroup: query.siteGroup,
				limit: query.limit ?? 50,
			}),
			runtime.repos.submissions.countByStatus(),
		]);

		return c.json(
			{
				items: tiles.map((tile) => ({
					id: tile.id.toString(),
					kind: tile.kind,
					status: tile.status,
					siteGroup: tile.siteGroup ?? null,
					title: tile.title ?? null,
					createdAt: tile.createdAt.toISOString(),
				})),
				counts,
			},
			200,
		);
	});

	router.openapi(getSubmissionRoute, async (c) => {
		const { id } = c.req.valid("param");
		const submissionId = isId(id) ? parseId(id) : undefined;
		if (submissionId === undefined) {
			return c.json({ error: "Submission not found.", code: "NOT_FOUND" }, 404);
		}
		const runtime = c.get("runtime");
		const submission = await runtime.repos.submissions.get(submissionId);
		if (!submission) {
			return c.json({ error: "Submission not found.", code: "NOT_FOUND" }, 404);
		}

		const [artifactRows, linkedReports] = await Promise.all([
			runtime.repos.artifacts.listForSubmission(submissionId),
			runtime.db.select({ id: abuseReports.id }).from(abuseReports).where(eq(abuseReports.submissionId, submissionId)),
		]);

		return c.json(
			{
				id: submission.id.toString(),
				kind: submission.kind,
				status: submission.status,
				siteGroup: submission.siteGroup ?? null,
				title: submission.title ?? null,
				info: submission.info ?? null,
				data: withoutBackendSecrets(submission.data as Record<string, unknown>),
				createdAt: isoDate(submission.createdAt) ?? new Date(0).toISOString(),
				updatedAt: isoDate(submission.updatedAt) ?? new Date(0).toISOString(),
				artifacts: artifactRows.map((a) => ({
					id: a.id.toString(),
					kind: a.kind,
					name: a.name ?? null,
					mimeType: a.mimeType ?? null,
					size: a.size,
					createdAt: a.createdAt.toISOString(),
				})),
				reportIds: linkedReports.map((r) => r.id.toString()),
			},
			200,
		);
	});

	return router;
}
