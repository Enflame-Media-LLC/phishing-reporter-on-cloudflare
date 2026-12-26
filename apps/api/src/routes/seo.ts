import { OpenAPIHono } from "@hono/zod-openapi";
import type { BuildOgSvgInput } from "@phishing/core/images/og";
import { isId, parseId } from "@phishing/shared";
import type { Context } from "hono";
import type { ApiAppEnv } from "../types";
import { getDefaultEdgeCache, scheduleBackground } from "./schemas";

function escapeHtmlAttr(raw: string): string {
	return raw
		.replace(/&/g, "&amp;")
		.replace(/"/g, "&quot;")
		.replace(/'/g, "&#39;")
		.replace(/</g, "&lt;")
		.replace(/>/g, "&gt;");
}

function escapeXmlText(raw: string): string {
	return raw.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;");
}

async function renderOgCardPng(input: BuildOgSvgInput): Promise<Uint8Array> {
	const [{ buildOgSvg, renderSvgToPng }, wasmMod] = await Promise.all([
		import("@phishing/core/images/og"),
		import("@resvg/resvg-wasm/index_bg.wasm"),
	]);
	const svg = buildOgSvg(input);
	return renderSvgToPng(svg, { wasmModule: wasmMod.default });
}

interface PageMetaTags {
	title: string;
	description: string;
	canonicalUrl: string;
	ogImageUrl: string;
}

async function serveRewrittenSpaHtml(c: Context<ApiAppEnv>, meta: PageMetaTags): Promise<Response> {
	const cache = getDefaultEdgeCache();
	const cacheKey = new Request(c.req.url, { method: "GET" });
	const cached = cache ? await cache.match(cacheKey) : undefined;
	if (cached) return cached;

	const indexReq = new Request(new URL("/index.html", c.req.url));
	const baseResponse = c.env.ASSETS
		? await c.env.ASSETS.fetch(indexReq)
		: new Response(
				'<!doctype html><html lang="en"><head><meta charset="utf-8" /><title>Phishing Support</title></head><body><div id="app"></div></body></html>',
				{ headers: { "Content-Type": "text/html; charset=utf-8" } },
			);

	const safeTitle = escapeHtmlAttr(meta.title.slice(0, 120));
	const safeDesc = escapeHtmlAttr(meta.description.slice(0, 220));
	const safeCanonical = escapeHtmlAttr(meta.canonicalUrl);
	const safeImage = escapeHtmlAttr(meta.ogImageUrl);

	const injectedHeadTags = [
		`<meta name="description" content="${safeDesc}" />`,
		`<meta property="og:type" content="website" />`,
		`<meta property="og:title" content="${safeTitle}" />`,
		`<meta property="og:description" content="${safeDesc}" />`,
		`<meta property="og:image" content="${safeImage}" />`,
		`<meta property="og:url" content="${safeCanonical}" />`,
		`<meta name="twitter:card" content="summary_large_image" />`,
		`<meta name="twitter:title" content="${safeTitle}" />`,
		`<meta name="twitter:description" content="${safeDesc}" />`,
		`<meta name="twitter:image" content="${safeImage}" />`,
		`<link rel="canonical" href="${safeCanonical}" />`,
	].join("\n");

	const rewriter = new HTMLRewriter()
		.on("title", {
			element(el) {
				el.setInnerContent(meta.title.slice(0, 120), { html: false });
			},
		})
		.on("head", {
			element(el) {
				el.append(injectedHeadTags, { html: true });
			},
		});

	const rewritten = rewriter.transform(baseResponse);
	const headers = new Headers(rewritten.headers);
	headers.set("Content-Type", "text/html; charset=utf-8");
	headers.set("Cache-Control", "public, max-age=60");
	const finalResponse = new Response(rewritten.body, { status: 200, headers });

	if (cache) scheduleBackground(c, cache.put(cacheKey, finalResponse.clone()));
	return finalResponse;
}

export function createSeoRouter(): OpenAPIHono<ApiAppEnv> {
	const router = new OpenAPIHono<ApiAppEnv>();

	router.get("/robots.txt", (c) => {
		const siteUrl = c.get("siteUrl");
		const body = [
			"User-agent: *",
			"Allow: /",
			"Disallow: /operator/",
			"Disallow: /api/operator/",
			`Sitemap: ${siteUrl}/sitemap.xml`,
			"",
		].join("\n");
		return new Response(body, {
			status: 200,
			headers: {
				"Content-Type": "text/plain; charset=utf-8",
				"Cache-Control": "public, max-age=3600",
			},
		});
	});

	router.get("/sitemap.xml", async (c) => {
		const cache = getDefaultEdgeCache();
		const cacheKey = new Request(c.req.url, { method: "GET" });
		const cached = cache ? await cache.match(cacheKey) : undefined;
		if (cached) return cached;

		const runtime = c.get("runtime");
		const siteUrl = c.get("siteUrl");
		const [tiles, campaigns] = await Promise.all([
			runtime.repos.submissions.listTiles({ limit: 200 }),
			runtime.repos.campaigns.listCampaigns(100),
		]);

		const urls = [
			`<url><loc>${escapeXmlText(`${siteUrl}/`)}</loc></url>`,
			`<url><loc>${escapeXmlText(`${siteUrl}/reports`)}</loc></url>`,
			`<url><loc>${escapeXmlText(`${siteUrl}/providers`)}</loc></url>`,
			...tiles.map(
				(t) =>
					`<url><loc>${escapeXmlText(`${siteUrl}/submissions/${t.id.toString()}`)}</loc><lastmod>${t.createdAt.toISOString()}</lastmod></url>`,
			),
			...campaigns.map(
				(camp) =>
					`<url><loc>${escapeXmlText(`${siteUrl}/campaigns/${camp.id.toString()}`)}</loc><lastmod>${camp.updatedAt.toISOString()}</lastmod></url>`,
			),
		];

		const xml = `<?xml version="1.0" encoding="UTF-8"?>\n<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">\n${urls.join("\n")}\n</urlset>\n`;
		const res = new Response(xml, {
			status: 200,
			headers: {
				"Content-Type": "application/xml; charset=utf-8",
				"Cache-Control": "public, max-age=300",
			},
		});
		if (cache) scheduleBackground(c, cache.put(cacheKey, res.clone()));
		return res;
	});

	const handleDefaultOg = async (c: Context<ApiAppEnv>) => {
		const cache = getDefaultEdgeCache();
		const cacheKey = new Request(c.req.url, { method: "GET" });
		const cached = cache ? await cache.match(cacheKey) : undefined;
		if (cached) return cached;

		const siteHost = new URL(c.get("siteUrl")).host;
		const png = await renderOgCardPng({
			title: "Phishing Support",
			subtitle: "Automated phishing investigation & abuse takedown coordination",
			badge: "Threat Intelligence",
			siteHost,
		});
		const res = new Response(new Uint8Array(png), {
			status: 200,
			headers: {
				"Content-Type": "image/png",
				"Content-Length": String(png.byteLength),
				"Cache-Control": "public, max-age=3600",
			},
		});
		if (cache) scheduleBackground(c, cache.put(cacheKey, res.clone()));
		return res;
	};

	router.get("/opengraph-image", handleDefaultOg);
	router.get("/twitter-image", handleDefaultOg);

	router.get("/submissions/:id/opengraph-image", async (c) => {
		const id = c.req.param("id");
		const submissionId = isId(id) ? parseId(id) : undefined;
		if (submissionId === undefined) {
			return c.json({ error: "Submission not found.", code: "NOT_FOUND" }, 404);
		}

		const cache = getDefaultEdgeCache();
		const cacheKey = new Request(c.req.url, { method: "GET" });
		const cached = cache ? await cache.match(cacheKey) : undefined;
		if (cached) return cached;

		const runtime = c.get("runtime");
		const submission = await runtime.repos.submissions.get(submissionId);
		if (!submission) {
			return c.json({ error: "Submission not found.", code: "NOT_FOUND" }, 404);
		}

		const siteHost = new URL(c.get("siteUrl")).host;
		const png = await renderOgCardPng({
			title: submission.title ?? submission.siteGroup ?? `Case #${id}`,
			subtitle: `Status: ${submission.status} · Kind: ${submission.kind}`,
			badge: submission.status === "reported" ? "Reported Phishing" : "Case Analysis",
			siteHost,
		});

		const res = new Response(new Uint8Array(png), {
			status: 200,
			headers: {
				"Content-Type": "image/png",
				"Content-Length": String(png.byteLength),
				"Cache-Control": "public, max-age=600",
			},
		});
		if (cache) scheduleBackground(c, cache.put(cacheKey, res.clone()));
		return res;
	});

	router.get("/submissions/:id", async (c) => {
		const id = c.req.param("id");
		const siteUrl = c.get("siteUrl");
		let title = "Phishing Support — Case Report";
		let description = "Inspect phishing investigation evidence, artifacts, and abuse takedown status.";
		let ogImageUrl = `${siteUrl}/opengraph-image`;

		const submissionId = isId(id) ? parseId(id) : undefined;
		if (submissionId !== undefined) {
			const runtime = c.get("runtime");
			const submission = await runtime.repos.submissions.get(submissionId);
			if (submission) {
				const caseLabel = submission.title ?? submission.siteGroup ?? `Case ${id}`;
				title = `${caseLabel} — Phishing Support`;
				description = `Phishing investigation (${submission.kind}, status: ${submission.status}) tracked on ${new URL(siteUrl).host}.`;
				ogImageUrl = `${siteUrl}/submissions/${id}/opengraph-image`;
			}
		}

		return serveRewrittenSpaHtml(c, {
			title,
			description,
			canonicalUrl: `${siteUrl}/submissions/${id}`,
			ogImageUrl,
		});
	});

	router.get("/campaigns/:id", async (c) => {
		const id = c.req.param("id");
		const siteUrl = c.get("siteUrl");
		let title = "Phishing Support — Campaign Cluster";
		let description = "Correlated phishing campaign infrastructure, indicators, and takedown actions.";

		const campaignId = isId(id) ? parseId(id) : undefined;
		if (campaignId !== undefined) {
			const runtime = c.get("runtime");
			const campaign = await runtime.repos.campaigns.getCampaign(campaignId);
			if (campaign) {
				title = `${campaign.title ?? `Campaign ${id}`} — Phishing Support`;
				description = campaign.summary ?? description;
			}
		}

		return serveRewrittenSpaHtml(c, {
			title,
			description,
			canonicalUrl: `${siteUrl}/campaigns/${id}`,
			ogImageUrl: `${siteUrl}/opengraph-image`,
		});
	});

	return router;
}
