import { bytesFromAttachmentContent, type ParsedPostalEmail } from "./parse_postal";

export interface ExtractedEml {
	bytes: Uint8Array;
	filename: string;
	suffix: string;
	fromAttachment: boolean;
}

function isEmbeddedEmlAttachment(mimeType: string | null | undefined, filename: string | null | undefined): boolean {
	const ct = (mimeType ?? "").toLowerCase();
	if (ct === "message/rfc822") return true;
	const name = (filename ?? "").toLowerCase();
	return name.endsWith(".eml");
}

/**
 * Extracts embedded `.eml` attachments from a forwarded phishing report (`:att1`, `:att2`, ...).
 * When no embedded `.eml` attachments exist, returns the raw incoming email itself so direct
 * forwards and plain phishing reports are still analyzed.
 */
export function extractEmlsFromIncomingMessage(rawBytes: Uint8Array, parsed: ParsedPostalEmail): ExtractedEml[] {
	const embedded = parsed.attachments.filter((att) => isEmbeddedEmlAttachment(att.mimeType, att.filename));
	if (embedded.length > 0) {
		return embedded.map((att, index) => ({
			bytes: bytesFromAttachmentContent(att.content),
			filename: att.filename?.trim() || `attachment-${index + 1}.eml`,
			suffix: `:att${index + 1}`,
			fromAttachment: true,
		}));
	}

	return [
		{
			bytes: rawBytes,
			filename: "incoming.eml",
			suffix: "",
			fromAttachment: false,
		},
	];
}
