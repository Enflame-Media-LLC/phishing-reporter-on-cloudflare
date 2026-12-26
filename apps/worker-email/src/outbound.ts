import { abuseMailMessages, createAbuseRepo, createD1Db, MemoryDistributedLock, R2BlobStore } from "@phishing/db";
import { type CloudflareEnv, type EmailSendBinding, parseId } from "@phishing/shared";
import { eq } from "drizzle-orm";

export type OutboundErrorKind = "permanent" | "temporary" | "unknown";

export interface OutboundSendPayload {
	from: string;
	to: string[];
	replyTo: string;
	messageId: string;
	rawMimeBytes: Uint8Array;
	subject?: string;
	reportId?: string;
	routeId?: string;
	runId?: string;
	correlationKey?: string;
}

export type OutboundSendResult =
	| { ok: true; providerMessageId?: string; mailMessageId?: string; rawArtifactId?: string }
	| { ok: false; kind: OutboundErrorKind; detail: string; mailMessageId?: string };

export interface OutboundMailTransport {
	send(params: { from: string; to: string; rawMimeBytes: Uint8Array }): Promise<{ messageId?: string }>;
}

const PERMANENT_ERROR_RE =
	/\b5\d\d\b|user unknown|recipient address rejected|invalid recipient|mailbox unavailable|rejected by policy|blocked|disallowed|invalid mailbox|bad address/i;
const TEMPORARY_ERROR_RE = /\b4\d\d\b|greylist|try again|rate limit|too many requests|temporar|defer|busy|quota/i;

export function classifySendError(error: unknown): { kind: OutboundErrorKind; detail: string } {
	const detail = error instanceof Error ? error.message : String(error);
	if (PERMANENT_ERROR_RE.test(detail)) {
		return { kind: "permanent", detail };
	}
	if (TEMPORARY_ERROR_RE.test(detail)) {
		return { kind: "temporary", detail };
	}
	return { kind: "unknown", detail };
}

export function createCloudflareEmailTransport(sender: EmailSendBinding): OutboundMailTransport {
	return {
		async send({ from, to, rawMimeBytes }) {
			// In production Cloudflare Workers, `cloudflare:email`'s `EmailMessage` wraps raw RFC 5322 streams.
			// In Miniflare mocks where `cloudflare:email` may not be present or sender accepts plain objects, fall back cleanly.
			let messageArg: unknown;
			try {
				const mod = (await import("cloudflare:email" as string)) as {
					EmailMessage?: new (from: string, to: string, raw: ReadableStream<Uint8Array> | string) => unknown;
				};
				if (mod.EmailMessage) {
					const stream = new ReadableStream<Uint8Array>({
						start(controller) {
							controller.enqueue(new Uint8Array(rawMimeBytes));
							controller.close();
						},
					});
					messageArg = new mod.EmailMessage(from, to, stream);
				}
			} catch {
				messageArg = { from, to, raw: rawMimeBytes };
			}
			const result = await sender.send(messageArg ?? { from, to, raw: rawMimeBytes });
			return { messageId: result?.messageId };
		},
	};
}

/**
 * Sends a canonical abuse email via Cloudflare Email Sending (`EMAIL_SENDER`):
 * 1. Archives exact RFC 5322 bytes to R2 BEFORE send.
 * 2. Writes durable `abuse_mail_messages` preflight row (`status: "sending"`) BEFORE send.
 * 3. Sends via `OutboundMailTransport` and persists BOTH our generated `Message-ID`
 *    AND any Cloudflare-rewritten `providerMessageId` (stored in `references`) alongside `Reply-To`.
 */
export async function sendAbuseMailDirect(
	payload: OutboundSendPayload,
	env: CloudflareEnv,
	transportOverride?: OutboundMailTransport,
): Promise<OutboundSendResult> {
	const sender = env.EMAIL_SENDER;
	if (!transportOverride && !sender) {
		return { ok: false, kind: "temporary", detail: "EMAIL_SENDER binding is not configured." };
	}
	const transport = transportOverride ?? createCloudflareEmailTransport(sender!);

	const primaryTo = payload.to[0];
	if (!primaryTo) {
		return { ok: false, kind: "permanent", detail: "No recipient address provided." };
	}

	const reportId = payload.reportId ? parseId(payload.reportId) : undefined;
	const routeId = payload.routeId ? parseId(payload.routeId) : undefined;
	const runId = payload.runId ? parseId(payload.runId) : undefined;

	let mailMessageId: bigint | undefined;
	let rawArtifactId: bigint | undefined;

	const db = env.DB ? createD1Db(env.DB) : undefined;
	const blobs = env.ARTIFACTS_BUCKET ? new R2BlobStore(env.ARTIFACTS_BUCKET) : undefined;

	// Step 1 & 2: Archive raw MIME to R2 + write durable D1 preflight marker BEFORE sending!
	if (db && blobs && reportId !== undefined && routeId !== undefined) {
		const abuseRepo = createAbuseRepo({ db, blobs, locks: new MemoryDistributedLock() });
		const artifact = await abuseRepo.saveAbuseArtifact({
			reportId,
			routeId,
			runId: runId ?? null,
			kind: "outbound_eml",
			name: `outbound-${routeId.toString()}.eml`,
			mimeType: "message/rfc822",
			bytes: payload.rawMimeBytes,
		});
		rawArtifactId = artifact.id;

		const tokenMatch = payload.replyTo.match(/^abuse-([0-9a-f]{16,64})@/i);
		const preflight = await abuseRepo.recordMailMessage({
			reportId,
			routeId,
			runId: runId ?? null,
			direction: "outbound",
			kind: "abuse_report",
			status: "sending",
			fromAddress: payload.from,
			toAddresses: payload.to,
			subject: payload.subject ?? null,
			messageId: payload.messageId.toLowerCase(),
			references: [],
			replyAddress: payload.replyTo.toLowerCase(),
			correlationKey: payload.correlationKey ?? tokenMatch?.[1]?.toLowerCase() ?? null,
			rawArtifactId: artifact.id,
		});
		mailMessageId = preflight.id;
	} else if (blobs) {
		await blobs.putBlob(payload.rawMimeBytes, { contentType: "message/rfc822" });
	}

	try {
		const res = await transport.send({
			from: payload.from,
			to: primaryTo,
			rawMimeBytes: payload.rawMimeBytes,
		});

		const providerId = res.messageId?.trim().toLowerCase();
		if (db && mailMessageId !== undefined) {
			const refs = providerId && providerId !== payload.messageId.toLowerCase() ? [providerId] : [];
			await db
				.update(abuseMailMessages)
				.set({
					status: "sent",
					references: refs,
					updatedAt: new Date(),
				})
				.where(eq(abuseMailMessages.id, mailMessageId));
		}

		return {
			ok: true,
			providerMessageId: res.messageId,
			mailMessageId: mailMessageId?.toString(),
			rawArtifactId: rawArtifactId?.toString(),
		};
	} catch (err) {
		const classified = classifySendError(err);
		if (db && mailMessageId !== undefined) {
			await db
				.update(abuseMailMessages)
				.set({
					status: classified.kind === "unknown" ? "unknown_external_state" : "failed",
					error: classified.detail.slice(0, 500),
					updatedAt: new Date(),
				})
				.where(eq(abuseMailMessages.id, mailMessageId));
		}
		return {
			ok: false,
			kind: classified.kind,
			detail: classified.detail,
			mailMessageId: mailMessageId?.toString(),
		};
	}
}
