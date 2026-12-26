import { cloudflareTest } from "@cloudflare/vitest-plugin";
import { defineConfig } from "vitest/config";

export default defineConfig({
	plugins: [
		cloudflareTest({
			wrangler: { configPath: "./apps/worker-realtime/wrangler.jsonc" },
		}),
	],
	test: {
		include: ["apps/worker-realtime/**/*.vitest.ts"],
		exclude: ["**/node_modules/**"],
		testTimeout: 15_000,
	},
});
