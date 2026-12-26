import { defineConfig } from "vitest/config";

export default defineConfig({
	test: {
		include: ["packages/**/*.test.ts", "apps/container-bridge/**/*.test.ts"],
		exclude: ["**/node_modules/**", "**/*.vitest.ts"],
		environment: "node",
	},
});
