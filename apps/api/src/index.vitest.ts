import { SELF } from "cloudflare:test";
import { describe, expect, it } from "vitest";

describe("psh-api worker scaffold", () => {
	it("responds to GET /api/health with service metadata", async () => {
		const res = await SELF.fetch("https://spamreport.enflamemedia.com/api/health");
		expect(res.status).toBe(200);
		const body = await res.json<{ ok: boolean; service: string; siteUrl: string }>();
		expect(body).toEqual({
			ok: true,
			service: "psh-api",
			siteUrl: "https://spamreport.enflamemedia.com",
		});
	});
});
