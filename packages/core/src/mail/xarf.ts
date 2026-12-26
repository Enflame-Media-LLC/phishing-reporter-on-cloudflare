import { DEFAULT_MAIL_FROM, DEFAULT_SITE_URL } from "@phishing/shared";
import type { MailAttachment } from "./mime_composer";

export interface XarfMailPartsInput {
	reportId: string;
	sourceUrl: string;
	sourceIp?: string;
	category: "phishing" | "malware" | "fraud";
	reporterEmail?: string;
	siteUrl?: string;
	timestamp?: Date;
}

/**
 * Generates XARF JSON feedback-report MIME parts compliant with `multipart/report; report-type=feedback-report`.
 */
export function xarfMailParts(input: XarfMailPartsInput): MailAttachment[] {
	const occurred = (input.timestamp ?? new Date()).toISOString();
	const payload = {
		Version: "3",
		ReporterInfo: {
			ReporterOrg: "Phishing Support",
			ReporterOrgDomain: new URL(input.siteUrl ?? DEFAULT_SITE_URL).hostname,
			ReporterOrgEmail: input.reporterEmail ?? DEFAULT_MAIL_FROM,
		},
		Report: {
			ReportClass: "Content",
			ReportType: input.category === "malware" ? "Malware" : "Phishing",
			Date: occurred,
			SourceIp: input.sourceIp ?? undefined,
			Url: input.sourceUrl,
			ReportId: input.reportId,
		},
	};

	return [
		{
			filename: "report.json",
			contentType: "application/json; charset=utf-8",
			contentDisposition: "inline",
			extraHeaders: { "X-XARF": "PLAIN" },
			content: `${JSON.stringify(payload, null, 2)}\n`,
		},
	];
}
