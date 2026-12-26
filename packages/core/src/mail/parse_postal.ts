import PostalMime, { type Attachment, type Email } from "postal-mime";

export interface ParsedPostalEmail {
	rawHeaders: ReadonlyArray<{ key: string; value: string }>;
	fromAddress: string;
	fromName: string;
	toAddresses: string[];
	ccAddresses: string[];
	subject: string;
	messageId: string | undefined;
	inReplyTo: string | undefined;
	references: string[];
	date: Date | undefined;
	text: string;
	html: string;
	attachments: Attachment[];
	raw: Email;
}

export function bytesFromAttachmentContent(content: Attachment["content"]): Uint8Array {
	if (content instanceof Uint8Array) return content;
	if (content instanceof ArrayBuffer) return new Uint8Array(content);
	if (ArrayBuffer.isView(content)) return new Uint8Array(content.buffer, content.byteOffset, content.byteLength);
	return new TextEncoder().encode(String(content));
}

export function textFromAttachmentContent(content: Attachment["content"]): string {
	if (typeof content === "string") return content;
	return new TextDecoder("utf-8", { fatal: false }).decode(bytesFromAttachmentContent(content));
}

export function headerValues(parsed: ParsedPostalEmail, name: string): string[] {
	const target = name.toLowerCase();
	return parsed.rawHeaders.filter((h) => h.key.toLowerCase() === target).map((h) => h.value);
}

export function hasHeader(parsed: ParsedPostalEmail, name: string): boolean {
	const target = name.toLowerCase();
	return parsed.rawHeaders.some((h) => h.key.toLowerCase() === target);
}

export function extractAngleBracketIds(raw: string | undefined): string[] {
	if (!raw) return [];
	return [...new Set([...raw.matchAll(/<[^<>\s@]+@[^<>\s@]+>/g)].map((m) => m[0]!.toLowerCase()))];
}

export function stripHtmlTags(html: string): string {
	return html
		.replace(/<style\b[^>]*>[\s\S]*?<\/style>/gi, " ")
		.replace(/<script\b[^>]*>[\s\S]*?<\/script>/gi, " ")
		.replace(/<[^>]+>/g, " ")
		.replace(/&nbsp;/gi, " ")
		.replace(/&amp;/gi, "&")
		.replace(/&lt;/gi, "<")
		.replace(/&gt;/gi, ">")
		.replace(/&quot;/gi, '"')
		.replace(/\s+/g, " ")
		.trim();
}

/**
 * Normalizes inbound body text (plain text + `message/delivery-status` + `text/rfc822-headers`
 * + HTML fallback) for DSN classification and provider reply analysis.
 */
export function inboundBodyText(parsed: ParsedPostalEmail): string {
	const parts: string[] = [];
	if (parsed.text.trim()) {
		parts.push(parsed.text);
	} else if (parsed.html.trim()) {
		parts.push(stripHtmlTags(parsed.html));
	}

	for (const att of parsed.attachments) {
		const ct = (att.mimeType ?? "").toLowerCase();
		if (
			ct === "message/delivery-status" ||
			ct === "message/rfc822-headers" ||
			ct === "text/rfc822-headers" ||
			ct === "message/rfc822"
		) {
			const decoded = textFromAttachmentContent(att.content);
			if (decoded.trim()) parts.push(decoded);
		}
	}

	return parts.join("\n").replace(/\s+/g, " ").trim();
}

export async function parseEmailWithPostalMime(raw: Uint8Array | ArrayBuffer | string): Promise<ParsedPostalEmail> {
	const input =
		typeof raw === "string"
			? new TextEncoder().encode(raw)
			: raw instanceof Uint8Array
				? new Uint8Array(raw)
				: new Uint8Array(raw);
	const email = await PostalMime.parse(input, { attachmentEncoding: "arraybuffer" });

	const rawHeaders = (email.headers ?? []).map((h) => ({
		key: h.key.toLowerCase(),
		value: h.value ?? "",
	}));

	const extractList = (addrs: typeof email.to): string[] => {
		const out: string[] = [];
		for (const item of addrs ?? []) {
			if (item.address) out.push(item.address.toLowerCase());
			if ("group" in item && Array.isArray(item.group)) {
				for (const g of item.group) {
					if (g.address) out.push(g.address.toLowerCase());
				}
			}
		}
		return out;
	};

	const msgIdRaw = email.messageId ?? rawHeaders.find((h) => h.key === "message-id")?.value;
	const inReplyToRaw = email.inReplyTo ?? rawHeaders.find((h) => h.key === "in-reply-to")?.value;
	const referencesRaw = email.references ?? rawHeaders.find((h) => h.key === "references")?.value;

	const messageId = extractAngleBracketIds(msgIdRaw)[0] ?? msgIdRaw?.trim().toLowerCase() ?? undefined;
	const inReplyTo = extractAngleBracketIds(inReplyToRaw)[0] ?? inReplyToRaw?.trim().toLowerCase() ?? undefined;
	const references = extractAngleBracketIds(referencesRaw);

	let parsedDate: Date | undefined;
	if (email.date) {
		const d = new Date(email.date);
		if (!Number.isNaN(d.getTime())) parsedDate = d;
	}

	return {
		rawHeaders,
		fromAddress: (email.from?.address ?? "").toLowerCase(),
		fromName: email.from?.name ?? "",
		toAddresses: extractList(email.to),
		ccAddresses: extractList(email.cc),
		subject: email.subject ?? "",
		messageId,
		inReplyTo,
		references,
		date: parsedDate,
		text: email.text ?? "",
		html: email.html ?? "",
		attachments: email.attachments ?? [],
		raw: email,
	};
}
