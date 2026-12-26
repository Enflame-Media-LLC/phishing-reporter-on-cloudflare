import { describe, expect, test, vi } from "vitest";
import type { ImageProcessor } from "../images/types";
import {
	applyAttachmentPolicy,
	buildCanonicalAbuseMail,
	DEFAULT_MAIL_BUDGET_BYTES,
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
	});
});
