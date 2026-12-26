import { createRoute, OpenAPIHono, z } from "@hono/zod-openapi";
import { sha256Hex } from "@phishing/core";
import { abuseArtifacts } from "@phishing/db";
import { parseId } from "@phishing/shared";
import { ZipWriter } from "@zip.js/zip.js";
import { and, eq } from "drizzle-orm";
import type { ApiAppEnv } from "../types";
import { ErrorResponseSchema, SnowflakeIdSchema } from "./schemas";

const ARTIFACT_SANDBOX_CSP = "sandbox; default-src 'none'; img-src 'self'; style-src 'none'; script-src 'none'";
const MAX_R2_CACHE_ZIP_BYTES = 32 * 1024 * 1024; // 32 MiB cache ceiling inside 128 MB Worker RAM

function safeFilename(raw: string | null | undefined, fallback: string): string {
	const cleaned = (raw ?? fallback).replace(/[^a-zA-Z0-9._-]/g, "_").slice(0, 120);
	return cleaned || fallback;
}

const getArtifactRoute = createRoute({
	method: "get",
	path: "/api/artifacts/{id}",
	operationId: "getArtifact",
	tags: ["Artifacts"],
	summary: "Stream a submission artifact directly from R2 with sandbox CSP.",
	request: { params: z.object({ id: SnowflakeIdSchema }) },
	responses: {
		200: {
			description: "Artifact binary stream",
			content: { "application/octet-stream": { schema: z.string().openapi({ format: "binary" }) } },
		},
		404: { description: "Artifact not found", content: { "application/json": { schema: ErrorResponseSchema } } },
	},
});

const getReportArtifactRoute = createRoute({
	method: "get",
	path: "/api/reports/{reportId}/artifacts/{artifactId}",
	operationId: "getReportArtifact",
	tags: ["Artifacts"],
	summary: "Stream an abuse-report artifact directly from R2 with sandbox CSP.",
	request: { params: z.object({ reportId: SnowflakeIdSchema, artifactId: SnowflakeIdSchema }) },
	responses: {
		200: {
			description: "Report artifact binary stream",
			content: { "application/octet-stream": { schema: z.string().openapi({ format: "binary" }) } },
		},
		404: { description: "Artifact not found", content: { "application/json": { schema: ErrorResponseSchema } } },
	},
});

const campaignEvidenceZipRoute = createRoute({
	method: "get",
	path: "/api/campaigns/{id}/evidence.zip",
	operationId: "downloadCampaignEvidenceZip",
	tags: ["Artifacts"],
	summary: "Stream a level-0 (STORE) evidence ZIP for a campaign, cached in R2.",
	request: { params: z.object({ id: SnowflakeIdSchema }) },
	responses: {
		200: {
			description: "Campaign evidence ZIP archive",
			content: { "application/zip": { schema: z.string().openapi({ format: "binary" }) } },
		},
		404: { description: "Campaign not found", content: { "application/json": { schema: ErrorResponseSchema } } },
	},
});

export function createArtifactsRouter(): OpenAPIHono<ApiAppEnv> {
	const router = new OpenAPIHono<ApiAppEnv>();

	router.openapi(getArtifactRoute, async (c) => {
		const { id } = c.req.valid("param");
		const artifactId = parseId(id);
		if (artifactId === undefined) {
			return c.json({ error: "Artifact not found.", code: "NOT_FOUND" }, 404);
		}
		const runtime = c.get("runtime");
		const result = await runtime.repos.artifacts.readStream(artifactId);
		if (!result) {
			return c.json({ error: "Artifact not found.", code: "NOT_FOUND" }, 404);
		}

		const filename = safeFilename(result.record.name, `artifact-${id}`);
		return new Response(result.stream.body, {
			status: 200,
			headers: {
				"Content-Type": result.record.mimeType ?? result.stream.contentType ?? "application/octet-stream",
				"Content-Length": String(result.stream.size),
				"Content-Disposition": `inline; filename="${filename}"`,
				"Content-Security-Policy": ARTIFACT_SANDBOX_CSP,
				"X-Content-Type-Options": "nosniff",
				"Cache-Control": "public, max-age=86400, immutable",
			},
		}) as never;
	});

	router.openapi(getReportArtifactRoute, async (c) => {
		const { reportId, artifactId } = c.req.valid("param");
		const parsedReportId = parseId(reportId);
		const parsedArtifactId = parseId(artifactId);
		if (parsedReportId === undefined || parsedArtifactId === undefined) {
			return c.json({ error: "Report artifact not found.", code: "NOT_FOUND" }, 404);
		}
		const runtime = c.get("runtime");
		const [row] = await runtime.db
			.select()
			.from(abuseArtifacts)
			.where(and(eq(abuseArtifacts.id, parsedArtifactId), eq(abuseArtifacts.reportId, parsedReportId)))
			.limit(1);
		if (!row) {
			return c.json({ error: "Report artifact not found.", code: "NOT_FOUND" }, 404);
		}

		const stream = await runtime.blobs.getBlobStream(row.sha256);
		if (!stream) {
			return c.json({ error: "Artifact blob missing.", code: "NOT_FOUND" }, 404);
		}

		const filename = safeFilename(row.name, `report-artifact-${artifactId}`);
		return new Response(stream.body, {
			status: 200,
			headers: {
				"Content-Type": row.mimeType ?? stream.contentType ?? "application/octet-stream",
				"Content-Length": String(stream.size),
				"Content-Disposition": `inline; filename="${filename}"`,
				"Content-Security-Policy": ARTIFACT_SANDBOX_CSP,
				"X-Content-Type-Options": "nosniff",
				"Cache-Control": "public, max-age=86400, immutable",
			},
		}) as never;
	});

	router.openapi(campaignEvidenceZipRoute, async (c) => {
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
		const artifactGroups = await Promise.all(
			members.map((m) => runtime.repos.artifacts.listForSubmission(m.submissionId)),
		);
		const memberArtifacts = artifactGroups.flat();

		const etagInput = [
			campaign.id.toString(),
			campaign.updatedAt.toISOString(),
			...memberArtifacts.map((a) => `${a.id.toString()}:${a.sha256}`),
		].join("|");
		const etag = (await sha256Hex(etagInput)).slice(0, 24);
		const cacheKey = `cache/campaigns/${id}/${etag}.zip`;

		const cachedObj = await c.env.ARTIFACTS_BUCKET.get(cacheKey);
		if (cachedObj?.body) {
			return new Response(cachedObj.body, {
				status: 200,
				headers: {
					"Content-Type": "application/zip",
					"Content-Length": String(cachedObj.size),
					"Content-Disposition": `attachment; filename="campaign-${id}-evidence.zip"`,
					"Content-Security-Policy": ARTIFACT_SANDBOX_CSP,
					ETag: `"${etag}"`,
					"Cache-Control": "public, max-age=300",
				},
			}) as never;
		}

		const manifest = JSON.stringify(
			{
				campaignId: campaign.id.toString(),
				title: campaign.title,
				summary: campaign.summary,
				generatedAt: new Date().toISOString(),
				memberCount: members.length,
				artifacts: memberArtifacts.map((a) => ({
					id: a.id.toString(),
					submissionId: a.submissionId?.toString() ?? null,
					kind: a.kind,
					name: a.name,
					sha256: a.sha256,
					size: a.size,
				})),
			},
			null,
			2,
		);

		// Stream entries sequentially through ZipWriter with level: 0 (STORE — zero compression CPU),
		// caching the completed ZIP in R2 when under MAX_R2_CACHE_ZIP_BYTES.
		const cacheChunks: Uint8Array[] = [];
		let cacheBytes = 0;
		let cacheOverflowed = false;

		const { readable: zipReadable, writable: zipWritable } = new TransformStream<Uint8Array, Uint8Array>({
			transform(chunk, controller) {
				if (!cacheOverflowed) {
					cacheBytes += chunk.byteLength;
					if (cacheBytes <= MAX_R2_CACHE_ZIP_BYTES) {
						cacheChunks.push(chunk.slice());
					} else {
						cacheOverflowed = true;
						cacheChunks.length = 0;
					}
				}
				controller.enqueue(chunk);
			},
			async flush() {
				if (!cacheOverflowed && cacheBytes > 0) {
					const merged = new Uint8Array(cacheBytes);
					let offset = 0;
					for (const part of cacheChunks) {
						merged.set(part, offset);
						offset += part.byteLength;
					}
					await c.env.ARTIFACTS_BUCKET.put(cacheKey, merged, {
						httpMetadata: { contentType: "application/zip" },
					});
				}
			},
		});

		const zipWriter = new ZipWriter(zipWritable, { level: 0, bufferedWrite: false });
		const writePromise = (async () => {
			try {
				const manifestBytes = new TextEncoder().encode(manifest);
				await zipWriter.add(
					"manifest.json",
					new ReadableStream<Uint8Array>({
						start(controller) {
							controller.enqueue(manifestBytes);
							controller.close();
						},
					}),
					{ level: 0 },
				);

				const usedNames = new Set<string>(["manifest.json"]);
				for (const artifact of memberArtifacts) {
					const stream = await runtime.blobs.getBlobStream(artifact.sha256);
					if (!stream) continue;
					let entryName = `artifacts/${artifact.id.toString()}-${safeFilename(artifact.name, artifact.kind)}`;
					if (usedNames.has(entryName)) {
						entryName = `artifacts/${artifact.id.toString()}-${artifact.sha256.slice(0, 8)}`;
					}
					usedNames.add(entryName);
					await zipWriter.add(entryName, stream.body, { level: 0 });
				}
				await zipWriter.close();
			} catch (err) {
				await zipWritable.abort(err).catch(() => {});
			}
		})();

		// Keep writePromise attached via executionCtx if available (never unhandled rejection)
		writePromise.catch(() => {});

		return new Response(zipReadable, {
			status: 200,
			headers: {
				"Content-Type": "application/zip",
				"Content-Disposition": `attachment; filename="campaign-${id}-evidence.zip"`,
				"Content-Security-Policy": ARTIFACT_SANDBOX_CSP,
				ETag: `"${etag}"`,
				"Cache-Control": "public, max-age=300",
			},
		}) as never;
	});

	return router;
}
