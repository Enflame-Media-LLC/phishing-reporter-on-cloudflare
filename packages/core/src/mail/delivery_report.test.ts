import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { describe, expect, test } from "vitest";
import {
	type DeliveryOutcome,
	deliveryFailure,
	deliveryReport,
	extractEmlsFromIncomingMessage,
	inboundBodyText,
	parseEmailWithPostalMime,
} from "./index";

const FIXTURES_DIR = resolve(import.meta.dirname, "../../../../src/lib/abuse/mail/fixtures/delivery_reports");
const FIXTURE_MESSAGE_ID = `<abuse-${"5e".repeat(24)}@phishing.support>`;

function loadFixture(name: string): Uint8Array {
	return new Uint8Array(readFileSync(resolve(FIXTURES_DIR, name)));
}

const DELIVERY_REPORTS: Array<[name: string, outcome: DeliveryOutcome, returnsOurId: boolean]> = [
	["office365-forwarded-recipients-not-found.eml", "permanent", true],
	["icloud-postfix-rejected.eml", "permanent", true],
	["exim-permanent.eml", "permanent", true],
	["gmail-failed-permanently.eml", "permanent", true],
	["qmail-permanent.eml", "permanent", true],
	["exchange2003-recipient-not-recognized.eml", "permanent", false],
	["exchange2007-user-unknown.eml", "permanent", false],
	["office365-user-unknown.eml", "permanent", false],
	["opensmtpd-permanent.eml", "permanent", false],
	["postfix-mixed-recipients.eml", "permanent", false],
	["exim-delay-warning.eml", "temporary", false],
	["gmail-delay-warning.eml", "temporary", true],
	["outlook-delay.eml", "temporary", false],
	["postfix-temporary.eml", "temporary", true],
	["opensmtpd-delay-warning.eml", "temporary", false],
];

describe("Task 14 (PSH-14): postal-mime 17-fixture DSN parity & forwarded EML extraction", () => {
	test.each(DELIVERY_REPORTS)("%s classified via postal-mime as %s", async (name, outcome, returnsOurId) => {
		const parsed = await parseEmailWithPostalMime(loadFixture(name));
		const failure = deliveryFailure(parsed, ["spamreport.enflamemedia.com", "phishing.support"]);
		expect(failure).toBeDefined();
		expect(failure!.messageIds.includes(FIXTURE_MESSAGE_ID)).toBe(returnsOurId);
		expect(deliveryReport(inboundBodyText(parsed)).outcome).toBe(outcome);
	});

	test.each(["google-noreply-autoresponder.eml", "bluehost-noreply-autoresponder.eml"])(
		"%s autoresponder is NOT misclassified as a delivery report",
		async (name) => {
			const parsed = await parseEmailWithPostalMime(loadFixture(name));
			expect(deliveryFailure(parsed, ["spamreport.enflamemedia.com", "phishing.support"])).toBeUndefined();
		},
	);

	test("extracts multiple attached .eml files from a forwarded intake message with :att suffixes", async () => {
		const boundary = "----BOUNDARY_TEST_1234";
		const inner1 = "From: phish1@evil.example\r\nSubject: First Phish\r\n\r\nLogin at https://evil1.example";
		const inner2 = "From: phish2@evil.example\r\nSubject: Second Phish\r\n\r\nLogin at https://evil2.example";
		const outer = [
			"From: reporter@user.example",
			"To: report@spamreport.enflamemedia.com",
			"Subject: Fwd: Two phishing emails",
			"MIME-Version: 1.0",
			`Content-Type: multipart/mixed; boundary="${boundary}"`,
			"",
			`--${boundary}`,
			"Content-Type: text/plain; charset=utf-8",
			"",
			"Please check these two emails.",
			`--${boundary}`,
			'Content-Type: message/rfc822; name="first.eml"',
			'Content-Disposition: attachment; filename="first.eml"',
			"",
			inner1,
			`--${boundary}`,
			'Content-Type: message/rfc822; name="second.eml"',
			'Content-Disposition: attachment; filename="second.eml"',
			"",
			inner2,
			`--${boundary}--`,
			"",
		].join("\r\n");

		const rawBytes = new TextEncoder().encode(outer);
		const parsed = await parseEmailWithPostalMime(rawBytes);
		const extracted = extractEmlsFromIncomingMessage(rawBytes, parsed);
		expect(extracted).toHaveLength(2);
		expect(extracted[0]?.suffix).toBe(":att1");
		expect(extracted[1]?.suffix).toBe(":att2");
		expect(new TextDecoder().decode(extracted[0]!.bytes)).toContain("First Phish");
		expect(new TextDecoder().decode(extracted[1]!.bytes)).toContain("Second Phish");
		expect(extracted[0]?.filename).toBe("first.eml");
		expect(extracted[0]?.fromAttachment).toBe(true);
		expect(extracted[1]?.filename).toBe("second.eml");
		expect(extracted[1]?.fromAttachment).toBe(true);
	});

	test("handles .eml extension fallback, missing attachment filename, and direct non-attachment raw email fallback", () => {
		const rawBytes = new TextEncoder().encode("From: phish@evil.example\r\nSubject: Direct\r\n\r\nBody");
		const direct = extractEmlsFromIncomingMessage(rawBytes, {
			fromAddress: "phish@evil.example",
			toAddresses: ["report@spamreport.enflamemedia.com"],
			subject: "Direct",
			messageId: "<m1@evil.example>",
			inReplyTo: undefined,
			references: [],
			text: "Body",
			html: "",
			headers: new Map(),
			attachments: [{ filename: "logo.png", mimeType: "image/png", content: new Uint8Array([1, 2, 3]) }],
		});
		expect(direct).toEqual([{ bytes: rawBytes, filename: "incoming.eml", suffix: "", fromAttachment: false }]);

		const byExtAndUnnamed = extractEmlsFromIncomingMessage(rawBytes, {
			fromAddress: "user@example.com",
			toAddresses: ["report@spamreport.enflamemedia.com"],
			subject: "Fwd",
			messageId: "<m2@example.com>",
			inReplyTo: undefined,
			references: [],
			text: "",
			html: "",
			headers: new Map(),
			attachments: [
				{ filename: "Sample.EML", mimeType: "application/octet-stream", content: new TextEncoder().encode("E1") },
				{ filename: "   ", mimeType: "MESSAGE/RFC822", content: new TextEncoder().encode("E2") },
			],
		});
		expect(byExtAndUnnamed).toHaveLength(2);
		expect(byExtAndUnnamed[0]?.filename).toBe("Sample.EML");
		expect(byExtAndUnnamed[0]?.suffix).toBe(":att1");
		expect(byExtAndUnnamed[0]?.fromAttachment).toBe(true);
		expect(byExtAndUnnamed[1]?.filename).toBe("attachment-2.eml");
		expect(byExtAndUnnamed[1]?.suffix).toBe(":att2");
		expect(byExtAndUnnamed[1]?.fromAttachment).toBe(true);
	});
});
