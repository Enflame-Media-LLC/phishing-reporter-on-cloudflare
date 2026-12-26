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
			"reports/**",
			"node_modules/**",
		],
	},
});
