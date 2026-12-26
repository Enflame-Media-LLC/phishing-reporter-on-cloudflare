import { existsSync, mkdirSync, writeFileSync } from "node:fs";
import { resolve } from "node:path";
import { cloudflareTest } from "@cloudflare/vitest-plugin";
import { defineConfig } from "vitest/config";

const webDistDir = resolve(import.meta.dirname, "apps/web/dist");
const webIndexHtml = resolve(webDistDir, "index.html");
if (!existsSync(webIndexHtml)) {
	mkdirSync(webDistDir, { recursive: true });
	writeFileSync(
		webIndexHtml,
		'<!doctype html><html lang="en"><head><meta charset="utf-8" /><title>Phishing Support</title></head><body><div id="app"></div></body></html>\n',
		"utf8",
	);
}

const realtimeStubScript = `
import { DurableObject } from "cloudflare:workers";
export class RunStreamHub extends DurableObject {
	async fetch() { return Response.json({ ok: true, stub: "RunStreamHub" }); }
}
export class LiveVisitHub extends DurableObject {
	async fetch() { return Response.json({ ok: true, stub: "LiveVisitHub" }); }
}
export class CoordinatorLockDO extends DurableObject {
	async fetch() { return Response.json({ ok: true, stub: "CoordinatorLockDO" }); }
}
export default {
	async fetch() { return Response.json({ ok: true, service: "psh-worker-realtime" }); }
};
`;

const emailStubScript = `
export default {
	async fetch() { return Response.json({ ok: true, service: "psh-worker-email" }); },
	async email() {}
};
`;

export default defineConfig({
	plugins: [
		cloudflareTest({
			wrangler: { configPath: "./apps/api/wrangler.jsonc" },
			miniflare: {
				r2Buckets: {
					SAMPLES_BUCKET: "psh-samples-test",
				},
				workers: [
					{
						name: "psh-worker-realtime",
						modules: true,
						script: realtimeStubScript,
						compatibilityDate: "2025-09-01",
						compatibilityFlags: ["nodejs_compat"],
						durableObjects: {
							RUN_STREAM_HUB: "RunStreamHub",
							LIVE_VISIT_HUB: "LiveVisitHub",
							COORDINATOR_LOCK_DO: "CoordinatorLockDO",
						},
					},
					{
						name: "psh-worker-email",
						modules: true,
						script: emailStubScript,
						compatibilityDate: "2025-09-01",
						compatibilityFlags: ["nodejs_compat"],
					},
				],
			},
		}),
	],
	test: {
		include: ["apps/**/*.vitest.ts", "packages/**/*.vitest.ts"],
		exclude: ["**/node_modules/**", "apps/worker-realtime/**"],
		testTimeout: 15_000,
	},
});
