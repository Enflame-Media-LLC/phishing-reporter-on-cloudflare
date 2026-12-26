import { sha256Hex } from "@phishing/core";
import {
	correlateInboundReply,
	type DeliveryOutcome,
	extractEmlsFromIncomingMessage,
	inboundBodyText,
	parseEmailWithPostalMime,
} from "@phishing/core/mail";
import {
	createAbuseRepo,
	createArtifactsRepo,
	createD1Db,
	createMailIngestRepo,
	createSubmissionsRepo,
	MemoryDistributedLock,
	R2BlobStore,
} from "@phishing/db";
import {
	type CloudflareEnv,
	DEFAULT_INTAKE_ADDRESS,
	DEFAULT_MAIL_RETURN_PATH,
	DEFAULT_REPLY_DOMAIN,
	generateId,
	tierForJobType,
} from "@phishing/shared";

export const MAX_INBOUND_EMAIL_BYTES = 25 * 1024 * 1024; // 25 MiB

/** Minimal Cloudflare Email Routing `ForwardableEmailMessage` contract. */
export interface InboundEmailMessage {
	readonly from: string;
	readonly to: string;
	readonly headers: Headers;
	readonly raw: ReadableStream<Uint8Array>;
	readonly rawSize: number;
	setReject(reason: string): void;
}

export interface InboundEmailResult {
	ingestKey: string;
	route: "intake" | "reply" | "ignored" | "failed";
	deduplicated: boolean;
	reason?: string;
	submissionIds?: string[];
	correlatedRouteId?: string;
	deliveryOutcome?: DeliveryOutcome;
}

async function readBoundedStream(
	stream: ReadableStream<Uint8Array>,
	maxBytes: number,
): Promise<{ ok: true; bytes: Uint8Array } | { ok: false }> {
	const reader = stream.getReader();
	const chunks: Uint8Array[] = [];
	let total = 0;

	try {
		while (true) {
			const { done, value } = await reader.read();
			if (done) break;
			if (!value) continue;
			total += value.byteLength;
			if (total > maxBytes) {
				await reader.cancel("Inbound email exceeds 25 MiB limit");
				return { ok: false };
			}
			chunks.push(value);
		}
	} finally {
		reader.releaseLock();
	}

	const merged = new Uint8Array(total);
	let offset = 0;
	for (const chunk of chunks) {
		merged.set(chunk, offset);
		offset += chunk.byteLength;
	}
	return { ok: true, bytes: merged };
}

function recipientBucket(to: string, intakeAddress: string, returnPath: string): string {
	const norm = to.trim().toLowerCase();
	if (norm === intakeAddress.trim().toLowerCase()) return "intake";
	if (norm === returnPath.trim().toLowerCase()) return "bounce";
	if (norm.startsWith("abuse-")) return "reply";
	return "other";
}

export async function handleInboundEmail(
	message: InboundEmailMessage,
	env: CloudflareEnv,
): Promise<InboundEmailResult> {
	if (message.rawSize > MAX_INBOUND_EMAIL_BYTES) {
		message.setReject("Message exceeds 25 MiB limit.");
		return {
			ingestKey: `cf-email:rejected:oversize:${Date.now()}`,
			route: "ignored",
			deduplicated: false,
			reason: "exceeds_25mb",
		};
	}

	const read = await readBoundedStream(message.raw, MAX_INBOUND_EMAIL_BYTES);
	if (!read.ok) {
		message.setReject("Message exceeds 25 MiB limit.");
		return {
			ingestKey: `cf-email:rejected:oversize:${Date.now()}`,
			route: "ignored",
			deduplicated: false,
			reason: "exceeds_25mb",
		};
	}

	const rawBytes = read.bytes;
	const rawSha = await sha256Hex(rawBytes);
	const parsed = await parseEmailWithPostalMime(rawBytes);

	const intakeAddress = (env.INTAKE_ADDRESS ?? DEFAULT_INTAKE_ADDRESS).trim().toLowerCase();
	const replyDomain = (env.REPLY_DOMAIN ?? DEFAULT_REPLY_DOMAIN).trim().toLowerCase();
	const returnPath = (env.MAIL_RETURN_PATH ?? DEFAULT_MAIL_RETURN_PATH).trim().toLowerCase();
	const bucket = recipientBucket(message.to, intakeAddress, returnPath);
	const msgIdPart = parsed.messageId ? (await sha256Hex(parsed.messageId)).slice(0, 16) : rawSha.slice(0, 16);
	const ingestKey = `cf-email:${bucket}:${msgIdPart}:${rawSha.slice(0, 24)}`;

	const db = createD1Db(env.DB);
	const blobs = new R2BlobStore(env.ARTIFACTS_BUCKET);
	const locks = new MemoryDistributedLock();
	const mailIngestRepo = createMailIngestRepo({ db });
	const submissionsRepo = createSubmissionsRepo({ db, blobs });
	const artifactsRepo = createArtifactsRepo({ db, blobs });
	const abuseRepo = createAbuseRepo({ db, blobs, locks });

	// Atomic idempotency claim via `mail_ingest.ingest_key`
	const existing = await mailIngestRepo.getByIngestKey(ingestKey);
	if (existing?.terminal) {
		return {
			ingestKey,
			route: existing.route,
			deduplicated: true,
			reason: existing.reason ?? "duplicate_delivery",
		};
	}

	const claim = await mailIngestRepo.claimIngestKey({
		mailbox: message.to.toLowerCase(),
		ingestKey,
		messageId: parsed.messageId ?? null,
		route: "ignored",
		reason: "processing",
		terminal: false,
	});
	if (!claim.claimed) {
		return {
			ingestKey,
			route: existing?.route ?? "ignored",
			deduplicated: true,
			reason: "concurrent_duplicate",
		};
	}

	const ownDomains = [
		replyDomain,
		...(env.OWN_SERVICE_DOMAINS ?? "")
			.split(",")
			.map((d) => d.trim().toLowerCase())
			.filter(Boolean),
	];

	// 1. Check strict provider reply or DSN bounce correlation first
	const correlation = await correlateInboundReply({
		db,
		envelopeTo: message.to,
		parsed,
		replyDomain,
		ownDomains,
	});

	if (correlation) {
		const rawArtifact = await abuseRepo.saveAbuseArtifact({
			reportId: correlation.outboundMessage.reportId,
			routeId: correlation.outboundMessage.routeId,
			kind: correlation.isBounce ? "bounce_dsn" : "provider_reply_eml",
			name: `inbound-${rawSha.slice(0, 12)}.eml`,
			mimeType: "message/rfc822",
			bytes: rawBytes,
		});

		const recorded = await abuseRepo.recordMailMessage({
			reportId: correlation.outboundMessage.reportId,
			routeId: correlation.outboundMessage.routeId,
			direction: "inbound",
			kind: correlation.isBounce ? "bounce" : "provider_reply",
			status: "received",
			messageId: parsed.messageId ?? `<inbound-${rawSha.slice(0, 24)}@${replyDomain}>`,
			inReplyTo: parsed.inReplyTo ?? null,
			references: parsed.references,
			replyAddress: correlation.outboundMessage.replyAddress ?? null,
			correlationKey: correlation.outboundMessage.correlationKey ?? null,
			fromAddress: parsed.fromAddress || message.from.toLowerCase(),
			toAddresses: parsed.toAddresses.length > 0 ? parsed.toAddresses : [message.to.toLowerCase()],
			subject: parsed.subject,
			textBody: inboundBodyText(parsed),
			rawArtifactId: rawArtifact.id,
			occurredAt: parsed.date ?? new Date(),
		});

		const job = await abuseRepo.enqueueJob({
			jobType: "classify_provider_reply",
			reportId: correlation.outboundMessage.reportId,
			routeId: correlation.outboundMessage.routeId,
			payload: {
				mailMessageId: recorded.id.toString(),
				correlationSource: correlation.correlationSource,
				isBounce: correlation.isBounce,
				deliveryOutcome: correlation.deliveryOutcome ?? null,
				deliveryDiagnostic: correlation.deliveryDiagnostic ?? null,
			},
			dedupeKey: `classify_provider_reply:${recorded.id.toString()}`,
		});

		await env.PRIORITY_QUEUE?.send({
			jobId: job.id.toString(),
			jobType: "classify_provider_reply",
			tier: tierForJobType("classify_provider_reply"),
			reportId: correlation.outboundMessage.reportId.toString(),
			routeId: correlation.outboundMessage.routeId.toString(),
		});

		await mailIngestRepo.updateDisposition(ingestKey, {
			route: "reply",
			reason: correlation.isBounce
				? `bounce:${correlation.deliveryOutcome ?? "permanent"}`
				: correlation.correlationSource,
			terminal: true,
		});

		return {
			ingestKey,
			route: "reply",
			deduplicated: false,
			correlatedRouteId: correlation.outboundMessage.routeId.toString(),
			deliveryOutcome: correlation.deliveryOutcome,
		};
	}

	// 2. Phishing intake (`report@spamreport.enflamemedia.com`)
	if (message.to.trim().toLowerCase() === intakeAddress) {
		const extracted = extractEmlsFromIncomingMessage(rawBytes, parsed);
		const submissionIds: string[] = [];

		for (const item of extracted) {
			const itemSha = await sha256Hex(item.bytes);
			const itemParsed = item.fromAttachment ? await parseEmailWithPostalMime(item.bytes) : parsed;
			const dedupeKey = `cf-intake:${itemSha}${item.suffix}:${generateId().toString()}`;

			const created = await submissionsRepo.create({
				kind: "email",
				source: "cf_email_routing",
				status: "queued",
				dedupeKey,
				title: itemParsed.subject || item.filename,
				data: {
					kind: "email",
					email: {
						subject: itemParsed.subject,
						from: itemParsed.fromAddress,
						sizeBytes: item.bytes.byteLength,
						ingestKey,
					},
				},
			});

			await artifactsRepo.saveBytes({
				submissionId: created.id,
				kind: "raw_email",
				name: item.filename,
				mimeType: "message/rfc822",
				bytes: item.bytes,
			});

			const job = await abuseRepo.enqueueJob({
				jobType: "analyze_email",
				payload: { submissionId: created.id.toString(), ingestKey },
				dedupeKey: `analyze_email:${created.id.toString()}`,
			});

			await env.PRIORITY_QUEUE?.send({
				jobId: job.id.toString(),
				jobType: "analyze_email",
				tier: tierForJobType("analyze_email"),
				submissionId: created.id.toString(),
			});

			submissionIds.push(created.id.toString());
		}

		await mailIngestRepo.updateDisposition(ingestKey, {
			route: "intake",
			reason: `created:${submissionIds.length}`,
			terminal: true,
		});

		return {
			ingestKey,
			route: "intake",
			deduplicated: false,
			submissionIds,
		};
	}

	// 3. Unmatched / uncorrelated email — mark terminal ignored (never loose sender/subject matching)
	await mailIngestRepo.updateDisposition(ingestKey, {
		route: "ignored",
		reason: "unmatched_recipient_or_thread",
		terminal: true,
	});

	return {
		ingestKey,
		route: "ignored",
		deduplicated: false,
		reason: "unmatched_recipient_or_thread",
	};
}
