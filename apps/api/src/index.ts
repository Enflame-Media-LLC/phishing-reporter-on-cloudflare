import type { CloudflareEnv } from "@phishing/shared";
import { createApiApp } from "./app";

export { createApiApp } from "./app";

const app = createApiApp();

export default {
	fetch(request: Request, env: CloudflareEnv, ctx: ExecutionContext): Response | Promise<Response> {
		return app.fetch(request, env, ctx);
	},
} satisfies ExportedHandler<CloudflareEnv>;
