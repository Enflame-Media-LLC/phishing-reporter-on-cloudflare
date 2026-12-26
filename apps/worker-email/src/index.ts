import type { CloudflareEnv } from "@phishing/shared";
import { handleInboundEmail, type InboundEmailMessage } from "./inbound";

export { handleInboundEmail } from "./inbound";

export default {
	async fetch(): Promise<Response> {
		return Response.json({ ok: true, service: "psh-worker-email" });
	},
	async email(message: InboundEmailMessage, env: CloudflareEnv, _ctx: ExecutionContext): Promise<void> {
		await handleInboundEmail(message, env);
	},
};
