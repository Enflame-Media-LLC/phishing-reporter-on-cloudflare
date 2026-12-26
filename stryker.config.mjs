import { createRequire } from "node:module";

const require = createRequire(import.meta.url);

/** @type {import('@stryker-mutator/api/core').PartialStrykerOptions} */
export default {
	packageManager: "npm",
	plugins: [require.resolve("@stryker-mutator/vitest-runner")],
	testRunner: "vitest",
	vitest: {
		configFile: "vitest.unit.config.ts",
	},
	coverageAnalysis: "perTest",
	ignorePatterns: [
		"/src",
		"/drizzle",
		"/docs",
		"/docker",
		"/public",
		"/apps/web/dist",
		"/.superpowers",
		"/.tokensave",
		"/.wrangler",
		"/.next",
		"/reports",
	],
	mutate: [
		"packages/shared/src/**/*.ts",
		"packages/db/src/types.ts",
		"packages/db/src/util.ts",
		"packages/db/src/locks.ts",
		"packages/db/src/storage/**/*.ts",
		"packages/core/src/security/ip.ts",
		"packages/core/src/network/service_identity.ts",
		"packages/core/src/config/env.ts",
		"packages/core/src/util/hash.ts",
		"packages/core/src/domain/**/*.ts",
		"packages/api-client/src/client.ts",
		"!**/*.test.ts",
		"!**/*.vitest.ts",
		"!packages/shared/src/index.ts",
		"!packages/shared/src/live_visit/index.ts",
		"!packages/db/src/storage/index.ts",
		"!packages/shared/src/env.ts",
		"!packages/shared/src/bridges.ts",
	],
	reporters: ["progress", "clear-text", "json"],
	jsonReporter: {
		fileName: "reports/mutation/mutation.json",
	},
	thresholds: {
		high: 80,
		low: 70,
		break: 70,
	},
	timeoutMS: 15000,
	tempDirName: ".stryker-tmp",
};
