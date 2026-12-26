import { DEFAULT_MAIL_FROM, DEFAULT_REPLY_DOMAIN } from "@phishing/shared";

const MAILBOX_RE = /^[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+$/;
const HEADER_CONTROL_RE = /[\r\n\0]/;

export interface MailAttachment {
	filename: string;
	contentType: string;
	content: Uint8Array | string;
	contentDisposition?: "attachment" | "inline";
	extraHeaders?: Record<string, string>;
}

export interface BuildCanonicalAbuseMailInput {
	from?: string;
	to: readonly string[];
	cc?: readonly string[];
	subject: string;
	textBody: string;
	replyDomain?: string;
	correlationToken?: string;
	inReplyTo?: string;
	references?: readonly string[];
	xarfParts?: readonly MailAttachment[];
	attachments?: readonly MailAttachment[];
	date?: Date;
}

export interface BuiltAbuseMail {
	rawBytes: Uint8Array;
	from: string;
	to: string[];
	replyTo: string;
	messageId: string;
	correlationToken: string;
	boundary: string;
}

export function assertSafeHeaderValue(name: string, value: string): string {
	if (HEADER_CONTROL_RE.test(name) || HEADER_CONTROL_RE.test(value)) {
		throw new Error(`Unsafe control character (CR/LF/NUL) detected in mail header "${name}".`);
	}
	return value;
}

export function assertSafeMailbox(address: string): string {
	if (HEADER_CONTROL_RE.test(address)) {
		throw new Error(`Invalid mailbox address: "${address.slice(0, 80)}".`);
	}
	const trimmed = address.trim();
	if (!MAILBOX_RE.test(trimmed)) {
		throw new Error(`Invalid mailbox address: "${trimmed.slice(0, 80)}".`);
	}
	return trimmed.toLowerCase();
}

export function generateCorrelationToken(): string {
	const bytes = new Uint8Array(24);
	crypto.getRandomValues(bytes);
	return Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
}

export function encodeQuotedPrintable(text: string): string {
	const bytes = new TextEncoder().encode(text.replace(/\r?\n/g, "\r\n"));
	const lines: string[] = [];
	let line = "";

	const flush = (soft = false) => {
		if (soft) {
			lines.push(`${line}=`);
		} else {
			lines.push(line);
		}
		line = "";
	};

	for (let i = 0; i < bytes.length; i++) {
		const b = bytes[i]!;
		if (b === 0x0d && bytes[i + 1] === 0x0a) {
			flush(false);
			i++;
			continue;
		}
		const encoded =
			(b >= 33 && b <= 60) || (b >= 62 && b <= 126) || b === 9 || b === 32
				? String.fromCharCode(b)
				: `=${b.toString(16).toUpperCase().padStart(2, "0")}`;

		if (line.length + encoded.length > 75) {
			flush(true);
		}
		line += encoded;
	}
	if (line.length > 0 || lines.length === 0) {
		flush(false);
	}
	return lines.join("\r\n");
}

export function encodeBase64Lines(bytes: Uint8Array): string {
	let binary = "";
	const chunkSize = 0x8000;
	for (let i = 0; i < bytes.length; i += chunkSize) {
		const slice = bytes.subarray(i, Math.min(i + chunkSize, bytes.length));
		binary += String.fromCharCode(...slice);
	}
	const b64 = btoa(binary);
	const out: string[] = [];
	for (let i = 0; i < b64.length; i += 76) {
		out.push(b64.slice(i, i + 76));
	}
	return out.join("\r\n");
}

function sanitizeFilename(name: string): string {
	return name.replace(/[^A-Za-z0-9._-]/g, "_").slice(0, 120) || "attachment.bin";
}

function concatUint8Arrays(chunks: readonly Uint8Array[]): Uint8Array {
	let total = 0;
	for (const c of chunks) total += c.byteLength;
	const merged = new Uint8Array(total);
	let offset = 0;
	for (const c of chunks) {
		merged.set(c, offset);
		offset += c.byteLength;
	}
	return merged;
}

function encodeMimePart(att: MailAttachment): Uint8Array {
	const enc = new TextEncoder();
	const ct = assertSafeHeaderValue("Content-Type", att.contentType.trim());
	const safeName = sanitizeFilename(att.filename);
	const isEml = ct.toLowerCase().startsWith("message/rfc822");
	const isTextOrJson =
		ct.toLowerCase().startsWith("text/") ||
		ct.toLowerCase().startsWith("application/json") ||
		ct.toLowerCase().includes("xarf");

	const headers: string[] = [];
	const disposition = att.contentDisposition ?? "attachment";
	headers.push(`Content-Type: ${ct}; name="${safeName}"`);
	headers.push(`Content-Disposition: ${disposition}; filename="${safeName}"`);
	if (att.extraHeaders) {
		for (const [k, v] of Object.entries(att.extraHeaders)) {
			headers.push(`${assertSafeHeaderValue(k, k)}: ${assertSafeHeaderValue(k, v)}`);
		}
	}

	const rawBytes = typeof att.content === "string" ? enc.encode(att.content) : att.content;

	if (isEml) {
		headers.push("Content-Transfer-Encoding: 8bit");
		return concatUint8Arrays([enc.encode(`${headers.join("\r\n")}\r\n\r\n`), rawBytes, enc.encode("\r\n")]);
	}
	if (isTextOrJson) {
		headers.push("Content-Transfer-Encoding: quoted-printable");
		const text = typeof att.content === "string" ? att.content : new TextDecoder().decode(rawBytes);
		return enc.encode(`${headers.join("\r\n")}\r\n\r\n${encodeQuotedPrintable(text)}\r\n`);
	}

	headers.push("Content-Transfer-Encoding: base64");
	return enc.encode(`${headers.join("\r\n")}\r\n\r\n${encodeBase64Lines(rawBytes)}\r\n`);
}

/**
 * Pure Web-API RFC 5322 & XARF `multipart/report` MIME composer (zero `nodemailer`, zero `node:crypto`).
 */
export function buildCanonicalAbuseMail(input: BuildCanonicalAbuseMailInput): BuiltAbuseMail {
	if (input.to.length === 0) {
		throw new Error("At least one recipient mailbox is required.");
	}

	const from = assertSafeMailbox(input.from ?? DEFAULT_MAIL_FROM);
	const to = input.to.map(assertSafeMailbox);
	const cc = (input.cc ?? []).map(assertSafeMailbox);
	const subject = assertSafeHeaderValue("Subject", input.subject);
	const replyDomain = assertSafeHeaderValue(
		"Reply-Domain",
		(input.replyDomain ?? DEFAULT_REPLY_DOMAIN).trim().toLowerCase(),
	);
	const correlationToken = input.correlationToken ?? generateCorrelationToken();
	if (!/^[0-9a-f]{16,64}$/i.test(correlationToken)) {
		throw new Error("Invalid correlationToken format.");
	}

	const replyTo = assertSafeMailbox(`abuse-${correlationToken.toLowerCase()}@${replyDomain}`);
	const messageId = assertSafeHeaderValue("Message-ID", `<abuse-${correlationToken.toLowerCase()}@${replyDomain}>`);
	const boundary = `----psh_${correlationToken.slice(0, 24)}`;
	const dateHeader = (input.date ?? new Date()).toUTCString();

	const topHeaders: string[] = [
		`From: ${from}`,
		`To: ${to.join(", ")}`,
		...(cc.length > 0 ? [`Cc: ${cc.join(", ")}`] : []),
		`Reply-To: ${replyTo}`,
		`Message-ID: ${messageId}`,
		`Date: ${dateHeader}`,
		`Subject: ${subject}`,
		`X-Abuse-Report-Correlation: ${correlationToken.toLowerCase()}`,
		"MIME-Version: 1.0",
	];

	if (input.inReplyTo) {
		topHeaders.push(`In-Reply-To: ${assertSafeHeaderValue("In-Reply-To", input.inReplyTo.trim())}`);
	}
	if (input.references && input.references.length > 0) {
		const safeRefs = input.references.map((r) => assertSafeHeaderValue("References", r.trim()));
		topHeaders.push(`References: ${safeRefs.join(" ")}`);
	}

	const enc = new TextEncoder();
	const xarfParts = input.xarfParts ?? [];
	const attachments = input.attachments ?? [];
	const hasMultipart = xarfParts.length > 0 || attachments.length > 0;

	if (!hasMultipart) {
		topHeaders.push('Content-Type: text/plain; charset="utf-8"');
		topHeaders.push("Content-Transfer-Encoding: quoted-printable");
		const rawBytes = enc.encode(`${topHeaders.join("\r\n")}\r\n\r\n${encodeQuotedPrintable(input.textBody)}\r\n`);
		return { rawBytes, from, to, replyTo, messageId, correlationToken, boundary };
	}

	const multipartType =
		xarfParts.length > 0
			? `multipart/report; report-type=feedback-report; boundary="${boundary}"`
			: `multipart/mixed; boundary="${boundary}"`;
	topHeaders.push(`Content-Type: ${multipartType}`);

	const chunks: Uint8Array[] = [
		enc.encode(`${topHeaders.join("\r\n")}\r\n\r\n`),
		enc.encode(`--${boundary}\r\n`),
		enc.encode('Content-Type: text/plain; charset="utf-8"\r\nContent-Transfer-Encoding: quoted-printable\r\n\r\n'),
		enc.encode(`${encodeQuotedPrintable(input.textBody)}\r\n`),
	];

	for (const part of [...xarfParts, ...attachments]) {
		chunks.push(enc.encode(`--${boundary}\r\n`));
		chunks.push(encodeMimePart(part));
	}

	chunks.push(enc.encode(`--${boundary}--\r\n`));

	return {
		rawBytes: concatUint8Arrays(chunks),
		from,
		to,
		replyTo,
		messageId,
		correlationToken,
		boundary,
	};
}
