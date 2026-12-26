import { DEFAULT_SITE_URL, type CloudflareEnv } from "@phishing/shared";

/** Stub API + Static Assets entrypoint — replaced by Hono OpenAPI 3.1 in PSH-11. */
export default {
	async fetch(request: Request, env: CloudflareEnv): Promise<Response> {
		const url = new URL(request.url);
		if (url.pathname === "/api/health") {
			return Response.json({
				ok: true,
				service: "psh-api",
				siteUrl: env.SITE_URL ?? DEFAULT_SITE_URL,
			});
		}
		if (env.ASSETS) {
			return env.ASSETS.fetch(request);
		}
		return new Response("Not Found", { status: 404 });
	},
} satisfies ExportedHandler<CloudflareEnv>;
