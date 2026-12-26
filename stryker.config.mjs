/** @type {import('@stryker-mutator/api/core').PartialStrykerOptions} */
export default {
	packageManager: "npm",
	testRunner: "vitest",
	vitest: {
		configFile: "vitest.unit.config.ts",
	},
	coverageAnalysis: "perTest",
	mutate: [
		"packages/shared/src/**/*.ts",
		"packages/db/src/types.ts",
		"packages/db/src/util.ts",
		"packages/db/src/storage/**/*.ts",
		"!**/*.test.ts",
		"!**/*.vitest.ts",
		"!**/index.ts",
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
