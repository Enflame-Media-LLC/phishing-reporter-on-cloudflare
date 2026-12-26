import { createRoute, OpenAPIHono, z } from "@hono/zod-openapi";
import { envBool } from "@phishing/core";
import { abuseTargets, submissions } from "@phishing/db";
import { desc, eq } from "drizzle-orm";
import type { ApiAppEnv } from "../types";
import { ErrorResponseSchema, getDefaultEdgeCache, scheduleBackground } from "./schemas";

function csvCell(value: string): string {
	const safe = /^[=+\-@\t\r]/.test(value) ? `'${value}` : value;
	if (/[",\r\n]/.test(safe)) {
		return `"${safe.replace(/"/g, '""')}"`;
	}
	return safe;
}

function deterministicUuidFromId(id: string): string {
	const hex = BigInt(id).toString(16).padStart(32, "0").slice(-32);
	return `${hex.slice(0, 8)}-${hex.slice(8, 12)}-4${hex.slice(13, 16)}-a${hex.slice(17, 20)}-${hex.slice(20, 32)}`;
}

const phishingCsvRoute = createRoute({
	method: "get",
	path: "/feeds/phishing.csv",
	operationId: "getPhishingCsvFeed",
	tags: ["Feeds"],
	summary: "Download active reported phishing indicators as CSV.",
	responses: {
		200: {
			description: "CSV threat-intelligence feed",
			content: { "text/csv": { schema: z.string() } },
		},
		404: { description: "Public feeds disabled", content: { "application/json": { schema: ErrorResponseSchema } } },
	},
});

const mispManifestRoute = createRoute({
	method: "get",
	path: "/feeds/misp/manifest.json",
	operationId: "getMispManifest",
	tags: ["Feeds"],
	summary: "Fetch MISP feed manifest.json.",
	responses: {
		200: {
			description: "MISP manifest",
			content: { "application/json": { schema: z.record(z.string(), z.unknown()) } },
		},
		404: { description: "Public feeds disabled", content: { "application/json": { schema: ErrorResponseSchema } } },
	},
});

const mispEventRoute = createRoute({
	method: "get",
	path: "/feeds/misp/{file}",
	operationId: "getMispEventFile",
	tags: ["Feeds"],
	summary: "Fetch an individual MISP event JSON file.",
	request: {
		params: z.object({ file: z.string().min(5).max(80) }),
	},
	responses: {
		200: {
			description: "MISP event document",
			content: { "application/json": { schema: z.record(z.string(), z.unknown()) } },
		},
		404: { description: "Event not found", content: { "application/json": { schema: ErrorResponseSchema } } },
	},
});

export function createFeedsRouter(): OpenAPIHono<ApiAppEnv> {
	const router = new OpenAPIHono<ApiAppEnv>();

	router.openapi(phishingCsvRoute, async (c) => {
		const envRecord = c.env as unknown as Record<string, unknown>;
		if (!envBool(envRecord, "PUBLIC_FEEDS_ENABLED", true)) {
			return c.json({ error: "Public feeds are disabled.", code: "FEEDS_DISABLED" }, 404);
		}

		const cache = getDefaultEdgeCache();
		const cacheKey = new Request(c.req.url, { method: "GET" });
		const cached = cache ? await cache.match(cacheKey) : undefined;
		if (cached) return cached as never;

		const runtime = c.get("runtime");
		const siteUrl = c.get("siteUrl");
		const rows = await runtime.db
			.select({
				id: submissions.id,
				siteGroup: submissions.siteGroup,
				title: submissions.title,
				createdAt: submissions.createdAt,
			})
			.from(submissions)
			.where(eq(submissions.status, "reported"))
			.orderBy(desc(submissions.createdAt))
			.limit(500);

		const lines = ["submission_id,site_group,title,created_at,case_url"];
		for (const row of rows) {
			const id = row.id.toString();
			lines.push(
				[
					csvCell(id),
					csvCell(row.siteGroup ?? ""),
					csvCell(row.title ?? ""),
					csvCell(row.createdAt.toISOString()),
					csvCell(`${siteUrl}/submissions/${id}`),
				].join(","),
			);
		}

		const res = new Response(`${lines.join("\n")}\n`, {
			status: 200,
			headers: {
				"Content-Type": "text/csv; charset=utf-8",
				"Cache-Control": "public, max-age=300",
			},
		});
		if (cache) scheduleBackground(c, cache.put(cacheKey, res.clone()));
		return res as never;
	});

	router.openapi(mispManifestRoute, async (c) => {
		const envRecord = c.env as unknown as Record<string, unknown>;
		if (!envBool(envRecord, "PUBLIC_FEEDS_ENABLED", true)) {
			return c.json({ error: "Public feeds are disabled.", code: "FEEDS_DISABLED" }, 404);
		}

		const cache = getDefaultEdgeCache();
		const cacheKey = new Request(c.req.url, { method: "GET" });
		const cached = cache ? await cache.match(cacheKey) : undefined;
		if (cached) return cached as never;

		const runtime = c.get("runtime");
		const reports = await runtime.repos.abuse.listReports(100);
		const manifest: Record<string, unknown> = {};
		for (const report of reports) {
			const uuid = deterministicUuidFromId(report.id.toString());
			manifest[uuid] = {
				Orgc: { name: "Phishing Support", uuid: "00000000-0000-4000-a000-000000000001" },
				date: report.createdAt.toISOString().slice(0, 10),
				info: report.description.slice(0, 140),
				timestamp: Math.floor(report.updatedAt.getTime() / 1000),
				threat_level_id: 2,
				analysis: 2,
			};
		}

		const res = c.json(manifest, 200, { "Cache-Control": "public, max-age=300" });
		if (cache) scheduleBackground(c, cache.put(cacheKey, res.clone()));
		return res;
	});

	router.openapi(mispEventRoute, async (c) => {
		const envRecord = c.env as unknown as Record<string, unknown>;
		if (!envBool(envRecord, "PUBLIC_FEEDS_ENABLED", true)) {
			return c.json({ error: "Public feeds are disabled.", code: "FEEDS_DISABLED" }, 404);
		}

		const { file } = c.req.valid("param");
		if (!/^[0-9a-f-]{36}\.json$/i.test(file)) {
			return c.json({ error: "MISP event not found.", code: "NOT_FOUND" }, 404);
		}
		const requestedUuid = file.slice(0, -5).toLowerCase();

		const cache = getDefaultEdgeCache();
		const cacheKey = new Request(c.req.url, { method: "GET" });
		const cached = cache ? await cache.match(cacheKey) : undefined;
		if (cached) return cached as never;

		const runtime = c.get("runtime");
		const reports = await runtime.repos.abuse.listReports(200);
		const matched = reports.find((r) => deterministicUuidFromId(r.id.toString()) === requestedUuid);
		if (!matched) {
			return c.json({ error: "MISP event not found.", code: "NOT_FOUND" }, 404);
		}

		const targets = await runtime.db.select().from(abuseTargets).where(eq(abuseTargets.reportId, matched.id));
		const eventDoc = {
			Event: {
				uuid: requestedUuid,
				info: matched.description,
				date: matched.createdAt.toISOString().slice(0, 10),
				timestamp: String(Math.floor(matched.updatedAt.getTime() / 1000)),
				Attribute: targets.map((t) => ({
					category: "Network activity",
					type: t.targetType === "ip" ? "ip-dst" : "domain",
					value: t.normalizedTarget,
				})),
			},
		};

		const res = c.json(eventDoc, 200, { "Cache-Control": "public, max-age=300" });
		if (cache) scheduleBackground(c, cache.put(cacheKey, res.clone()));
		return res;
	});

	return router;
}
