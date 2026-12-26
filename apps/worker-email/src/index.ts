import { WorkerEntrypoint } from "cloudflare:workers";
import type { CloudflareEnv, EmailWorkerService } from "@phishing/shared";

/**
 * Combined Cloudflare Email Routing inbound handler (`PSH-14`) and
 * Cloudflare Email Sending outbound RPC entrypoint (`PSH-15`).
 */
export default class EmailWorkerEntrypoint extends WorkerEntrypoint<CloudflareEnv> implements EmailWorkerService {
	async email(_message: ForwardableEmailMessage): Promise<void> {
		// Implemented in PSH-14.
	}

	async sendAbuseMail(
		_payload: Parameters<EmailWorkerService["sendAbuseMail"]>[0],
	): ReturnType<EmailWorkerService["sendAbuseMail"]> {
		// Implemented in PSH-15.
		return { ok: false, kind: "temporary", detail: "Email sending stub not yet implemented (PSH-15)." };
	}
}
