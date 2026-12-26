import { env, SELF } from "cloudflare:test";
import { applyD1Migrations } from "@phishing/db/test-helpers";
import type { CloudflareEnv } from "@phishing/shared";
import { beforeAll, describe, expect, it } from "vitest";
import { createPhishingApiClient } from "./index";

describe("Task 13 (PSH-13): Live typed openapi-fetch contract against Miniflare apps/api", () => {
	beforeAll(async () => {
		const base = env as unknown as CloudflareEnv;
		await applyD1Migrations(base.DB);
	});

	it("executes typed GET /api/health, GET /api/auth/me, GET /api/submissions, and unauthenticated 401 on operator endpoint", async () => {
		const client = createPhishingApiClient({
			baseUrl: "https://spamreport.enflamemedia.com",
			fetch: (input, init) => {
				const req = input instanceof Request ? input : new Request(input, init);
				return SELF.fetch(req);
			},
		});

		const health = await client.api.GET("/api/health");
		expect(health.response.status).toBe(200);
		expect(health.data).toEqual({
			ok: true,
			service: "psh-api",
			siteUrl: "https://spamreport.enflamemedia.com",
		});

		const me = await client.api.GET("/api/auth/me");
		expect(me.response.status).toBe(200);
		expect(me.data).toEqual({ authenticated: false, method: null });

		const subs = await client.api.GET("/api/submissions", { params: { query: { limit: 10 } } });
		expect(subs.response.status).toBe(200);
		expect(Array.isArray(subs.data?.items)).toBe(true);

		const brands = await client.api.GET("/api/operator/brands");
		expect(brands.response.status).toBe(401);
		expect(brands.error?.error).toContain("Operator login required");
	});
});
