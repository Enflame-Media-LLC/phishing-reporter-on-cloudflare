import { describe, expect, test, vi } from "vitest";
import type { ImageProcessor } from "../images/types";
import {
	applyAttachmentPolicy,
	assertSafeHeaderValue,
	assertSafeMailbox,
	buildCanonicalAbuseMail,
	DEFAULT_MAIL_BUDGET_BYTES,
	encodeBase64Lines,
	encodeQuotedPrintable,
	generateCorrelationToken,
	parseEmailWithPostalMime,
	STRICT_MAIL_BUDGET_BYTES,
	xarfMailParts,
} from "./index";

describe("Task 15 (PSH-15): RFC 5322 / XARF MIME composer & ImageProcessor attachment policy", () => {
	test("builds RFC 5322 + XARF multipart/report MIME that round-trips cleanly through postal-mime", async () => {
		const xarf = xarfMailParts({
			reportId: "720575940379279360",
			sourceUrl: "https://phish-demo.example/login",
			sourceIp: "198.51.100.42",
			reporterEmail: "support@spamreport.enflamemedia.com",
			category: "phishing",
		});

		const built = buildCanonicalAbuseMail({
			from: "support@spamreport.enflamemedia.com",
			to: ["abuse@registrar.example"],
			subject: "[Phishing Support] Abuse Report for phish-demo.example",
			textBody: "Please investigate phishing hosted at https://phish-demo.example/login.",
			replyDomain: "spamreport.enflamemedia.com",
			inReplyTo: "<prev-123@registrar.example>",
			references: ["<prev-123@registrar.example>"],
			xarfParts: xarf,
			attachments: [
				{
					filename: "evidence.eml",
					contentType: "message/rfc822",
					content: new TextEncoder().encode("From: bad@evil.example\r\nSubject: Phish\r\n\r\nBody"),
				},
				{
					filename: "screenshot.png",
					contentType: "image/png",
					content: new Uint8Array([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]),
				},
			],
		});

		expect(built.replyTo).toMatch(/^abuse-[0-9a-f]{48}@spamreport\.enflamemedia\.com$/);
		expect(built.messageId).toMatch(/^<abuse-[0-9a-f]{48}@spamreport\.enflamemedia\.com>$/);
		const rawText = new TextDecoder().decode(built.rawBytes);
		expect(rawText).toContain("multipart/report; report-type=feedback-report");
		expect(rawText).toContain('Content-Disposition: attachment; filename="evidence.eml"');

		const reparsed = await parseEmailWithPostalMime(built.rawBytes);
		expect(reparsed.fromAddress).toBe("support@spamreport.enflamemedia.com");
		expect(reparsed.toAddresses).toEqual(["abuse@registrar.example"]);
		expect(reparsed.subject).toBe("[Phishing Support] Abuse Report for phish-demo.example");
		expect(reparsed.messageId).toBe(built.messageId);
		expect(reparsed.inReplyTo).toBe("<prev-123@registrar.example>");
		expect(reparsed.text).toContain("https://phish-demo.example/login");
		expect(reparsed.attachments.length).toBeGreaterThanOrEqual(2);
	});

	test("rejects CRLF/NUL header injection and invalid mailboxes", () => {
		expect(() =>
			buildCanonicalAbuseMail({
				from: "support@spamreport.enflamemedia.com",
				to: ["abuse@registrar.example"],
				subject: "Bad\r\nBcc: attacker@evil.example",
				textBody: "Body",
			}),
		).toThrow(/header/i);

		expect(() =>
			buildCanonicalAbuseMail({
				from: "support@spamreport.enflamemedia.com",
				to: ["not-an-email"],
				subject: "Normal Subject",
				textBody: "Body",
			}),
		).toThrow(/mailbox/i);

		expect(() =>
			buildCanonicalAbuseMail({
				from: "support@spamreport.enflamemedia.com",
				to: ["abuse@registrar.example"],
				subject: "Null\0Byte",
				textBody: "Body",
			}),
		).toThrow(/header/i);
	});

	test("enforces 9 MiB / 6 MiB budgets via ImageProcessor and REFUSE_ATTACHED_FILES fallback", async () => {
		expect(DEFAULT_MAIL_BUDGET_BYTES).toBe(9 * 1024 * 1024);
		expect(STRICT_MAIL_BUDGET_BYTES).toBe(6 * 1024 * 1024);

		const fitImage = vi.fn(async () => ({
			bytes: new Uint8Array(1024),
			format: "jpeg" as const,
			width: 800,
			height: 600,
			transformed: true,
			passes: 1,
		}));
		const mockProcessor: ImageProcessor = {
			inspect: () => ({ format: "png", width: 2000, height: 1500, pixels: 3_000_000, bytes: 4 * 1024 * 1024 }),
			fitImage,
		};

		const hugeImg = new Uint8Array(4 * 1024 * 1024);
		const bigBlob = new Uint8Array(5 * 1024 * 1024);
		const budgeted = await applyAttachmentPolicy(
			[
				{ filename: "shot.png", contentType: "image/png", content: hugeImg, priority: 1 },
				{ filename: "dump.bin", contentType: "application/octet-stream", content: bigBlob, priority: 2 },
				{ filename: "extra.bin", contentType: "application/octet-stream", content: bigBlob, priority: 3 },
			],
			{ maxTotalBytes: STRICT_MAIL_BUDGET_BYTES, imageProcessor: mockProcessor },
		);

		expect(fitImage).toHaveBeenCalledTimes(1);
		expect(budgeted.totalBytes).toBeLessThanOrEqual(STRICT_MAIL_BUDGET_BYTES);
		expect(budgeted.droppedCount).toBe(1);
		expect(budgeted.attachments.map((a) => a.filename)).toEqual(["shot.png", "dump.bin"]);

		const refused = await applyAttachmentPolicy(
			[{ filename: "evidence.eml", contentType: "message/rfc822", content: new Uint8Array(100) }],
			{ refuseAttachedFiles: true },
		);
		expect(refused.refusedAll).toBe(true);
		expect(refused.attachments).toHaveLength(0);
		expect(refused.droppedCount).toBe(1);
		expect(refused.totalBytes).toBe(0);
	});

	test("covers plain-text mail, multipart/mixed, cc, custom correlationToken, xarf defaults/malware, QP/base64, and attachment policy boundaries", async () => {
		// XARF malware + defaults + timestamp + omitted sourceIp
		const ts = new Date("2026-12-26T00:00:00.000Z");
		const malwareXarf = xarfMailParts({
			reportId: "rep-1",
			sourceUrl: "https://mal.example/drop.exe",
			category: "malware",
			timestamp: ts,
		});
		expect(malwareXarf).toHaveLength(1);
		expect(malwareXarf[0]?.filename).toBe("report.json");
		expect(malwareXarf[0]?.contentType).toBe("application/json; charset=utf-8");
		expect(malwareXarf[0]?.contentDisposition).toBe("inline");
		expect(malwareXarf[0]?.extraHeaders).toEqual({ "X-XARF": "PLAIN" });
		const parsedXarf = JSON.parse(String(malwareXarf[0]?.content)) as {
			Version: string;
			ReporterInfo: { ReporterOrg: string; ReporterOrgDomain: string; ReporterOrgEmail: string };
			Report: {
				ReportClass: string;
				ReportType: string;
				Date: string;
				SourceIp?: string;
				Url: string;
				ReportId: string;
			};
		};
		expect(parsedXarf.Version).toBe("3");
		expect(parsedXarf.ReporterInfo.ReporterOrg).toBe("Phishing Support");
		expect(parsedXarf.ReporterInfo.ReporterOrgDomain).toBe("spamreport.enflamemedia.com");
		expect(parsedXarf.ReporterInfo.ReporterOrgEmail).toBe("support@spamreport.enflamemedia.com");
		expect(parsedXarf.Report.ReportClass).toBe("Content");
		expect(parsedXarf.Report.ReportType).toBe("Malware");
		expect(parsedXarf.Report.Date).toBe("2026-12-26T00:00:00.000Z");
		expect(parsedXarf.Report.SourceIp).toBeUndefined();
		expect(parsedXarf.Report.Url).toBe("https://mal.example/drop.exe");
		expect(parsedXarf.Report.ReportId).toBe("rep-1");

		// Helper edge cases
		expect(() => assertSafeHeaderValue("Bad\nName", "ok")).toThrow(/header/i);
		expect(assertSafeHeaderValue("X-Test", "value")).toBe("value");
		expect(assertSafeMailbox("  Abuse@Example.COM  ")).toBe("abuse@example.com");
		expect(() => assertSafeMailbox("a@b.com\r\n")).toThrow(/mailbox/i);
		expect(generateCorrelationToken()).toMatch(/^[0-9a-f]{48}$/);

		// Quoted-printable soft wrap (>75 chars), CRLF, non-ASCII, and '=' encoding
		const longQp = encodeQuotedPrintable(`a=b\n${"x".repeat(90)} café`);
		expect(longQp).toContain("a=3Db\r\n");
		expect(longQp).toContain("=\r\n");
		expect(longQp).toContain("=C3=A9");
		expect(encodeQuotedPrintable("")).toBe("");

		// Base64 wrapping at 76 chars
		const b64 = encodeBase64Lines(new Uint8Array(120).fill(0x61));
		const b64Lines = b64.split("\r\n");
		expect(b64Lines.length).toBeGreaterThan(1);
		expect(b64Lines[0]?.length).toBe(76);

		// Empty recipients & invalid correlation token rejected
		expect(() => buildCanonicalAbuseMail({ to: [], subject: "S", textBody: "B" })).toThrow(/recipient/i);
		expect(() =>
			buildCanonicalAbuseMail({
				to: ["abuse@example.com"],
				subject: "S",
				textBody: "B",
				correlationToken: "short",
			}),
		).toThrow(/correlationToken/i);

		// Plain-text single-part mail (no xarf, no attachments) + Cc + deterministic Date
		const plain = buildCanonicalAbuseMail({
			to: ["Abuse@Example.com"],
			cc: ["Copy@Example.com"],
			subject: "Plain Subject",
			textBody: "Plain body text",
			correlationToken: "ab".repeat(16),
			date: ts,
		});
		const plainText = new TextDecoder().decode(plain.rawBytes);
		expect(plainText).toContain("From: support@spamreport.enflamemedia.com\r\n");
		expect(plainText).toContain("To: abuse@example.com\r\n");
		expect(plainText).toContain("Cc: copy@example.com\r\n");
		expect(plainText).toContain("Date: Sat, 26 Dec 2026 00:00:00 GMT\r\n");
		expect(plainText).toContain('Content-Type: text/plain; charset="utf-8"\r\n');
		expect(plainText).toContain("Content-Transfer-Encoding: quoted-printable\r\n");
		expect(plainText).not.toContain("multipart/");
		expect(plain.boundary).toBe(`----psh_${"ab".repeat(12)}`);

		// Multipart/mixed (attachments without XARF), text attachment as Uint8Array, weird filename sanitization
		const mixed = buildCanonicalAbuseMail({
			to: ["abuse@example.com"],
			subject: "Mixed",
			textBody: "See attached",
			attachments: [
				{
					filename: "note with spaces?.txt",
					contentType: "text/plain",
					content: new TextEncoder().encode("hello=world"),
					extraHeaders: { "X-Custom": "yes" },
				},
				{
					filename: "",
					contentType: "application/octet-stream",
					content: "raw-string",
				},
			],
		});
		const mixedText = new TextDecoder().decode(mixed.rawBytes);
		expect(mixedText).toContain(`Content-Type: multipart/mixed; boundary="${mixed.boundary}"`);
		expect(mixedText).toContain('filename="note_with_spaces_.txt"');
		expect(mixedText).toContain("X-Custom: yes");
		expect(mixedText).toContain("hello=3Dworld");
		expect(mixedText).toContain('filename="attachment.bin"');

		// Attachment policy: priority sort, small image untouched, string length, exact budget boundary
		const untouchedFit = vi.fn();
		const res = await applyAttachmentPolicy(
			[
				{ filename: "low.txt", contentType: "text/plain", content: "12345" }, // default priority 100
				{ filename: "small.png", contentType: "image/png", content: new Uint8Array(5), priority: 10 },
				{ filename: "over.txt", contentType: "text/plain", content: "1", priority: 200 },
			],
			{
				maxTotalBytes: 10,
				maxImageBytes: 5,
				imageProcessor: {
					inspect: () => ({ format: "png", width: 10, height: 10, pixels: 100, bytes: 5 }),
					fitImage: untouchedFit,
				},
			},
		);
		expect(untouchedFit).not.toHaveBeenCalled();
		expect(res.refusedAll).toBe(false);
		expect(res.totalBytes).toBe(10);
		expect(res.droppedCount).toBe(1);
		expect(res.attachments.map((a) => a.filename)).toEqual(["small.png", "low.txt"]);
	});
});
