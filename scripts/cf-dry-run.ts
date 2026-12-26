import { existsSync, mkdirSync, writeFileSync } from "node:fs";
import { resolve } from "node:path";
import { spawnSync } from "node:child_process";

const repoRoot = resolve(import.meta.dir, "..");
const webDistDir = resolve(repoRoot, "apps/web/dist");
const webIndexHtml = resolve(webDistDir, "index.html");

if (!existsSync(webIndexHtml)) {
	mkdirSync(webDistDir, { recursive: true });
	writeFileSync(
		webIndexHtml,
		'<!doctype html><html lang="en"><head><meta charset="utf-8" /><title>Phishing Support</title></head><body><div id="app"></div></body></html>\n',
		"utf8",
	);
	console.log("[cf-dry-run] Created placeholder apps/web/dist/index.html for Static Assets dry-run.");
}

const workerConfigs = [
	"apps/worker-realtime/wrangler.jsonc",
	"apps/worker-email/wrangler.jsonc",
	"apps/worker-jobs/wrangler.jsonc",
	"apps/container-bridge/wrangler.jsonc",
	"apps/api/wrangler.jsonc",
];

const envs = [undefined, "staging", "production"] as const;

for (const configRel of workerConfigs) {
	const configPath = resolve(repoRoot, configRel);
	for (const envName of envs) {
		const args = ["wrangler", "deploy", "--dry-run", "--config", configPath];
		if (envName) {
			args.push("--env", envName);
		} else {
			args.push("--env=");
		}
		console.log(`\n[cf-dry-run] Checking ${configRel}${envName ? ` (env=${envName})` : " (default)"}...`);
		const result = spawnSync("bunx", args, {
			cwd: repoRoot,
			stdio: "inherit",
			env: {
				...process.env,
				WRANGLER_SEND_METRICS: "false",
				WRANGLER_HIDE_BANNER: "true",
			},
		});
		if (result.status !== 0) {
			console.error(
				`[cf-dry-run] FAILED for ${configRel}${envName ? ` (env=${envName})` : ""} with exit code ${result.status ?? 1}`,
			);
			process.exit(result.status ?? 1);
		}
	}
}

console.log("\n[cf-dry-run] All 5 Worker configs (default, staging, production) passed dry-run validation.");
