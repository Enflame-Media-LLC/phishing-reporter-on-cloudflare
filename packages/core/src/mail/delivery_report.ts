import { DEFAULT_REPLY_DOMAIN } from "@phishing/shared";
import { hasHeader, headerValues, type ParsedPostalEmail, textFromAttachmentContent } from "./parse_postal";

export type DeliveryOutcome = "permanent" | "temporary";

const FAILURE_SUBJECT =
	/undeliver|delivery (?:status|fail|problem|incomplete|has failed)|mail delivery|returned (?:mail|to sender)|returning message|failure notice|non[- ]?delivery|non remis|non recapitabile|unzustellbar/i;

const DSN_FIELD =
	"(?:Reporting-MTA|Received-From-MTA|Arrival-Date|Original-Recipient|Final-Recipient|Action|Status|Remote-MTA|Diagnostic-Code|Last-Attempt-Date|Will-Retry-Until|X-[A-Za-z-]+)";
const DIAGNOSTIC = new RegExp(`\\bDiagnostic-Code:\\s*(.+?)(?=\\s${DSN_FIELD}:|$)`, "i");
const PERMANENT_STATEMENT =
	/\b(?:permanent (?:error|failure)|failed permanently|fatal errors?|not going to try again)\b/i;
const TEMPORARY_STATEMENT =
	/\b(?:temporary (?:error|failure)|warning message only|delivery attempts will continue|not yet been delivered|will be retried|has been delayed|is delayed|still trying)\b/i;
const ENHANCED_CODE = /(?<![\d.])([45])\.[0-7]\.\d{1,3}(?![\d.])/;
const SMTP_CODE = /\b(?:said|error|returned|reply)\b[^.]{0,80}?\b([45])\d\d\b/i;

export function isDeliveryReport(parsed: ParsedPostalEmail): boolean {
	if (headerValues(parsed, "content-type").join(" ").toLowerCase().includes("report-type=delivery-status")) {
		return true;
	}
	if (hasHeader(parsed, "x-failed-recipients") || hasHeader(parsed, "x-ms-exchange-message-is-ndr")) {
		return true;
	}
	const sender = parsed.fromAddress;
	if (sender.startsWith("mailer-daemon@")) return true;

	const automated =
		sender.startsWith("postmaster@") ||
		headerValues(parsed, "auto-submitted").join(" ").toLowerCase().startsWith("auto-replied");
	return automated && FAILURE_SUBJECT.test(parsed.subject);
}

/**
 * Extracts delivery-report status and any returned Message-IDs matching our configured
 * service domain(s) (or `Original-Message-ID` from RFC 3464 delivery-status blocks).
 */
export function deliveryFailure(
	parsed: ParsedPostalEmail,
	ownDomains: readonly string[] = [DEFAULT_REPLY_DOMAIN],
): { messageIds: string[]; originalMessageIds: string[] } | undefined {
	if (!isDeliveryReport(parsed)) return undefined;

	const returned = parsed.attachments
		.filter((attachment) =>
			/^(?:message\/rfc822|text\/rfc822-headers|message\/rfc822-headers|message\/delivery-status)$/i.test(
				attachment.mimeType ?? "",
			),
		)
		.map((attachment) => textFromAttachmentContent(attachment.content))
		.join("\n");

	const text = `${parsed.text}\n${returned}`;
	const escapedDomains = ownDomains
		.map((d) => d.trim().toLowerCase().replace(/\./g, "\\."))
		.filter(Boolean)
		.join("|");

	const domainPattern = escapedDomains
		? new RegExp(`<[^<>\\s@]+@(?:${escapedDomains})>`, "gi")
		: /<[^<>\s@]+@spamreport\.enflamemedia\.com>/gi;

	const messageIds = [...new Set([...text.matchAll(domainPattern)].map((m) => m[0]!.toLowerCase()))];

	// Also capture any Original-Message-ID from RFC 3464 blocks (handles provider-rewritten Message-IDs!)
	const originalMessageIds = [
		...new Set([...text.matchAll(/Original-Message-ID:\s*(<[^<>\s@]+@[^<>\s@]+>)/gi)].map((m) => m[1]!.toLowerCase())),
	];

	return { messageIds, originalMessageIds };
}

export function deliveryReport(text: string): { outcome: DeliveryOutcome; diagnostic?: string } {
	const flat = text.replace(/\s+/g, " ");
	const diagnostic = flat.match(DIAGNOSTIC)?.[1]?.trim().slice(0, 1_000);
	return { outcome: deliveryOutcome(flat), ...(diagnostic ? { diagnostic } : {}) };
}

function deliveryOutcome(text: string): DeliveryOutcome {
	const statuses = [...text.matchAll(/\bStatus:\s*([245])\.\d{1,3}\.\d{1,3}\b/gi)].map((match) => match[1]);
	if (statuses.includes("5")) return "permanent";
	if (statuses.includes("4")) return "temporary";
	if (PERMANENT_STATEMENT.test(text)) return "permanent";
	if (TEMPORARY_STATEMENT.test(text)) return "temporary";
	const code = text.match(ENHANCED_CODE)?.[1] ?? text.match(SMTP_CODE)?.[1];
	return code === "4" ? "temporary" : "permanent";
}
