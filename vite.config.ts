import { defineConfig } from "vite-plus";

export default defineConfig({
	fmt: {
		useTabs: true,
		singleQuote: false,
		semi: true,
		printWidth: 120,
		ignorePatterns: [
			"src/**",
			"drizzle/**",
			"docs/**",
			"docker/**",
			"public/**",
			"apps/web/dist/**",
			"packages/api-client/openapi.json",
			"packages/api-client/src/schema.d.ts",
			"reports/**",
			"*.lock",
			"*.md",
			"*.sql",
		],
	},
	lint: {
		options: {
			typeAware: false,
		},
		ignorePatterns: [
			"src/**",
			"drizzle/**",
			"docs/**",
			"docker/**",
			"public/**",
			"apps/web/dist/**",
			"packages/api-client/openapi.json",
			"packages/api-client/src/schema.d.ts",
			"reports/**",
			"node_modules/**",
		],
	},
});
