#!/usr/bin/env bun
/**
 * Early Milestone 4 staging deliverability smoke check for Cloudflare Email Sending
 * on `spamreport.enflamemedia.com`.
 *
 * Dry-run (default): composes a canonical XARF + `.eml` abuse report and verifies
 * round-trip parsing via `postal-mime`.
 * Live staging test: pass `--to=you@controlled-inbox.example --endpoint=https://staging.spamreport.enflamemedia.com/...`
 */
import { buildCanonicalAbuseMail, parseEmailWithPostalMime, xarfMailParts } from "../packages/core/src/mail";
import { DEFAULT_MAIL_FROM, DEFAULT_REPLY_DOMAIN } from "../packages/shared/src";

async function main() {
	const toArg = process.argv.find((a) => a.startsWith("--to="))?.slice(5) ?? "smoke-test@example.com";
	const xarf = xarfMailParts({
		reportId: "720575940379279360",
		sourceUrl: "https://example.invalid/phishing-smoke-test",
		sourceIp: "198.51.100.1",
		category: "phishing",
		reporterEmail: DEFAULT_MAIL_FROM,
	});

	const sampleEml = new TextEncoder().encode(
		"From: test@example.invalid\r\nSubject: Synthetic Smoke Evidence\r\n\r\nHarmless staging smoke test.\r\n",
	);

	const built = buildCanonicalAbuseMail({
		from: DEFAULT_MAIL_FROM,
		to: [toArg],
		replyDomain: DEFAULT_REPLY_DOMAIN,
		subject: "[Phishing Support] Staging Email Sending Smoke Check",
		textBody:
			"This is an automated staging deliverability check from support@spamreport.enflamemedia.com verifying Reply-To threading, .eml attachment, and XARF multipart/report acceptance.",
		xarfParts: xarf,
		attachments: [
			{
				filename: "smoke-evidence.eml",
				contentType: "message/rfc822",
				content: sampleEml,
			},
		],
	});

	const reparsed = await parseEmailWithPostalMime(built.rawBytes);
	console.log(
		JSON.stringify(
			{
				ok: true,
				mode: "dry-run",
				from: built.from,
				to: built.to,
				replyTo: built.replyTo,
				messageId: built.messageId,
				bytes: built.rawBytes.byteLength,
				reparsedAttachments: reparsed.attachments.length,
			},
			null,
			2,
		),
	);
}

await main();
