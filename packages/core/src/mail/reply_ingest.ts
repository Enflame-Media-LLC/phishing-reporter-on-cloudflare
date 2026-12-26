import { type AbuseMailMessage, abuseMailMessages, type D1Db } from "@phishing/db";
import { DEFAULT_REPLY_DOMAIN } from "@phishing/shared";
import { eq, inArray } from "drizzle-orm";
import { type DeliveryOutcome, deliveryFailure, deliveryReport } from "./delivery_report";
import { headerValues, inboundBodyText, type ParsedPostalEmail } from "./parse_postal";

const ABUSE_TOKEN_PATTERN = /^abuse-([0-9a-f]{16,64})@(.+)$/i;

export interface ReplyCorrelationResult {
	matched: true;
	outboundMessage: AbuseMailMessage;
	correlationSource: "reply_address" | "message_id" | "provider_message_id" | "dsn_original_message_id";
	isBounce: boolean;
	deliveryOutcome?: DeliveryOutcome;
	deliveryDiagnostic?: string;
}

export function extractAbuseReplyTokens(
	envelopeTo: string,
	parsed: ParsedPostalEmail,
	replyDomain: string = DEFAULT_REPLY_DOMAIN,
): { tokens: string[]; addresses: string[] } {
	const normalizedDomain = replyDomain.trim().toLowerCase();
	const candidates = new Set<string>();
	if (envelopeTo) candidates.add(envelopeTo.trim().toLowerCase());
	for (const addr of parsed.toAddresses) candidates.add(addr.toLowerCase());
	for (const addr of parsed.ccAddresses) candidates.add(addr.toLowerCase());
	for (const headerName of ["delivered-to", "x-original-to", "envelope-to"]) {
		for (const val of headerValues(parsed, headerName)) {
			const cleaned = val.replace(/^.*</, "").replace(/>.*$/, "").trim().toLowerCase();
			if (cleaned) candidates.add(cleaned);
		}
	}

	const tokens: string[] = [];
	const addresses: string[] = [];
	for (const candidate of candidates) {
		const match = candidate.match(ABUSE_TOKEN_PATTERN);
		if (!match) continue;
		const token = match[1]!.toLowerCase();
		const domain = match[2]!.toLowerCase();
		if (domain === normalizedDomain) {
			tokens.push(token);
			addresses.push(candidate);
		}
	}
	return { tokens, addresses };
}

/**
 * Strictly correlates an inbound reply or DSN bounce to an outbound `abuse_mail_messages` row
 * via cryptographic `abuse-<token>@<replyDomain>`, our generated `Message-ID`, Cloudflare's
 * provider-assigned `Message-ID` (persisted in outbound `references`), or DSN `Original-Message-ID`.
 * NEVER falls back to loose sender/subject matching.
 */
export async function correlateInboundReply(params: {
	db: D1Db;
	envelopeTo: string;
	parsed: ParsedPostalEmail;
	replyDomain?: string;
	ownDomains?: readonly string[];
}): Promise<ReplyCorrelationResult | null> {
	const replyDomain = (params.replyDomain ?? DEFAULT_REPLY_DOMAIN).trim().toLowerCase();
	const ownDomains = params.ownDomains ?? [replyDomain];

	const dsn = deliveryFailure(params.parsed, ownDomains);
	const isBounce = Boolean(dsn);
	const bodyText = inboundBodyText(params.parsed);
	const reportInfo = isBounce ? deliveryReport(bodyText) : undefined;

	// 1. Cryptographic Reply-To address token (`abuse-<token>@spamreport.enflamemedia.com`)
	const { tokens, addresses } = extractAbuseReplyTokens(params.envelopeTo, params.parsed, replyDomain);
	if (addresses.length > 0) {
		const [byReplyAddr] = await params.db
			.select()
			.from(abuseMailMessages)
			.where(inArray(abuseMailMessages.replyAddress, addresses))
			.limit(1);
		if (byReplyAddr) {
			return {
				matched: true,
				outboundMessage: byReplyAddr,
				correlationSource: "reply_address",
				isBounce,
				deliveryOutcome: reportInfo?.outcome,
				deliveryDiagnostic: reportInfo?.diagnostic,
			};
		}
	}
	if (tokens.length > 0) {
		const [byCorrKey] = await params.db
			.select()
			.from(abuseMailMessages)
			.where(inArray(abuseMailMessages.correlationKey, tokens))
			.limit(1);
		if (byCorrKey) {
			return {
				matched: true,
				outboundMessage: byCorrKey,
				correlationSource: "reply_address",
				isBounce,
				deliveryOutcome: reportInfo?.outcome,
				deliveryDiagnostic: reportInfo?.diagnostic,
			};
		}
	}

	// 2. Direct Message-ID correlation (In-Reply-To, References, or DSN returned Message-IDs)
	const candidateIds = new Set<string>();
	if (params.parsed.inReplyTo) candidateIds.add(params.parsed.inReplyTo.toLowerCase());
	for (const ref of params.parsed.references) candidateIds.add(ref.toLowerCase());
	if (dsn) {
		for (const id of dsn.messageIds) candidateIds.add(id.toLowerCase());
		for (const id of dsn.originalMessageIds) candidateIds.add(id.toLowerCase());
	}

	if (candidateIds.size === 0) return null;
	const idList = Array.from(candidateIds);

	const [directMatch] = await params.db
		.select()
		.from(abuseMailMessages)
		.where(inArray(abuseMailMessages.messageId, idList))
		.limit(1);
	if (directMatch) {
		return {
			matched: true,
			outboundMessage: directMatch,
			correlationSource: isBounce ? "dsn_original_message_id" : "message_id",
			isBounce,
			deliveryOutcome: reportInfo?.outcome,
			deliveryDiagnostic: reportInfo?.diagnostic,
		};
	}

	// 3. Provider-rewritten Message-ID lookup (stored in outbound `abuse_mail_messages.references`)
	const outboundRows = await params.db
		.select()
		.from(abuseMailMessages)
		.where(eq(abuseMailMessages.direction, "outbound"))
		.limit(500);
	for (const row of outboundRows) {
		const refs = Array.isArray(row.references) ? row.references : [];
		if (refs.some((r) => candidateIds.has(r.toLowerCase()))) {
			return {
				matched: true,
				outboundMessage: row,
				correlationSource: "provider_message_id",
				isBounce,
				deliveryOutcome: reportInfo?.outcome,
				deliveryDiagnostic: reportInfo?.diagnostic,
			};
		}
	}

	return null;
}
