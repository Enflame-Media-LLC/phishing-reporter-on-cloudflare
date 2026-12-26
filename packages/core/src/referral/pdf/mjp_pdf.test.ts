import { PDFDocument } from "pdf-lib";
import { describe, expect, test } from "vitest";
import { generateMjpPdf, sanitizeWinAnsi } from "./mjp_pdf";

function makeTinyPng(): Uint8Array {
	return new Uint8Array([
		0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 0x00, 0x00, 0x00, 0x0d, 0x49, 0x48, 0x44, 0x52, 0x00, 0x00, 0x00,
		0x01, 0x00, 0x00, 0x00, 0x01, 0x08, 0x06, 0x00, 0x00, 0x00, 0x1f, 0x15, 0xc4, 0x89, 0x00, 0x00, 0x00, 0x0a, 0x49,
		0x44, 0x41, 0x54, 0x78, 0x9c, 0x63, 0x00, 0x01, 0x00, 0x00, 0x05, 0x00, 0x01, 0x0d, 0x0a, 0x2d, 0xb4, 0x00, 0x00,
		0x00, 0x00, 0x49, 0x45, 0x4e, 0x44, 0xae, 0x42, 0x60, 0x82,
	]);
}

describe("Workers-safe MJP PDF generator (packages/core/src/referral/pdf)", () => {
	test("preserves German umlauts and sharp-s in WinAnsi sanitization and replaces unsupported punctuation", () => {
		expect(sanitizeWinAnsi("Überprüfung — Königstraße 42, München (€ 100, § 263a)")).toBe(
			"Überprüfung - Königstraße 42, München (€ 100, § 263a)",
		);
		expect(sanitizeWinAnsi("a–b")).toBe("a-b");
		expect(sanitizeWinAnsi("„Test“ ”Ende” ‚Zitat‘ ‘A’\nZeile\tTab")).toBe("\"Test\" \"Ende\" 'Zitat' 'A' Zeile Tab");
		expect(sanitizeWinAnsi("Emoji 🚀")).toBe("Emoji ?");
		expect(sanitizeWinAnsi("\u00a0\u00ff\u0020\u007e")).toBe("\u00a0\u00ff\u0020\u007e");
		expect(sanitizeWinAnsi("\u001f\u007f\u009f")).toBe("???");
	});

	test("generates multi-page valid %PDF- with German umlauts, embedded PNG, invalid-image fallback, and metadata", async () => {
		const manyDomains = Array.from({ length: 65 }, (_, i) => `sparkasse-pruefung-${i}.example`);
		const pdf = await generateMjpPdf({
			kind: "complaint",
			campaignId: "720575940379279360",
			campaignTitle: "Sparkasse Phishing-Kampagne (Übersicht & Straße)",
			campaignSummary:
				"Koordinierte Phishing-Seite gegen Kunden in Österreich und Deutschland mit mehreren Weiterleitungen und gefälschten Login-Masken.",
			authorityName: "Zentralstelle Cybercrime Bayern",
			complainantName: "Max Müller",
			complainantAddress: "Königstraße 42, 70173 Stuttgart",
			complainantPhone: "+49 711 123456",
			siteUrl: "https://spamreport.enflamemedia.com",
			domains: manyDomains,
			indicators: [{ kind: "origin_ip", value: "198.51.100.42" }],
			caseReference: "AZ-2026-12345",
			images: [
				{ caption: "Screenshot 1", mimeType: "image/png", bytes: makeTinyPng() },
				{ caption: "Broken JPEG", mimeType: "image/jpeg", bytes: new Uint8Array([1, 2, 3]) },
			],
		});

		const header = new TextDecoder("latin1").decode(pdf.slice(0, 5));
		expect(header).toBe("%PDF-");
		const parsed = await PDFDocument.load(pdf);
		expect(parsed.getPageCount()).toBeGreaterThanOrEqual(2);
		expect(parsed.getTitle()).toContain("Strafanzeige");
		expect(parsed.getAuthor()).toBe("Max Müller");
		expect(parsed.getSubject()).toContain("Übersicht");

		const supplement = await generateMjpPdf({
			kind: "supplement",
			campaignId: "720575940379279360",
			campaignTitle: "Nachtrag",
			authorityName: "LKA BW",
			complainantName: "Max Müller",
			complainantAddress: "Stuttgart",
			siteUrl: "https://spamreport.enflamemedia.com",
			domains: ["extra.example"],
		});
		const parsedSupp = await PDFDocument.load(supplement);
		expect(parsedSupp.getTitle()).toContain("Nachtrag zur Strafanzeige");
		expect(parsedSupp.getPageCount()).toBe(1);
	});
});
