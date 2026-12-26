import { WorkerEntrypoint } from "cloudflare:workers";
import type { CloudflareEnv, EmailWorkerService } from "@phishing/shared";
import { handleInboundEmail, type InboundEmailMessage } from "./inbound";
import { sendAbuseMailDirect } from "./outbound";

export { handleInboundEmail } from "./inbound";
export { classifySendError, sendAbuseMailDirect } from "./outbound";

function decodeBase64(b64: string): Uint8Array {
	const binary = atob(b64);
	const out = new Uint8Array(binary.length);
	for (let i = 0; i < binary.length; i++) {
		out[i] = binary.charCodeAt(i);
	}
	return out;
}

export default class EmailWorkerEntrypoint extends WorkerEntrypoint<CloudflareEnv> implements EmailWorkerService {
	async fetch(): Promise<Response> {
		return Response.json({ ok: true, service: "psh-worker-email" });
	}

	async email(message: InboundEmailMessage): Promise<void> {
		await handleInboundEmail(message, this.env);
	}

	async sendAbuseMail(payload: {
		from: string;
		to: string[];
		replyTo: string;
		rawMimeBase64: string;
		messageId: string;
		reportId?: string;
		routeId?: string;
		subject?: string;
	}): Promise<
		| { ok: true; providerMessageId?: string }
		| { ok: false; kind: "permanent" | "temporary" | "unknown"; detail: string }
	> {
		const result = await sendAbuseMailDirect(
			{
				from: payload.from,
				to: payload.to,
				replyTo: payload.replyTo,
				messageId: payload.messageId,
				rawMimeBytes: decodeBase64(payload.rawMimeBase64),
				reportId: payload.reportId,
				routeId: payload.routeId,
				subject: payload.subject,
			},
			this.env,
		);
		if (result.ok) {
			return { ok: true, providerMessageId: result.providerMessageId };
		}
		return { ok: false, kind: result.kind, detail: result.detail };
	}
}
