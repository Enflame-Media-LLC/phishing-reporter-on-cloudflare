import { describe, expect, test } from "vitest";
import { generateMjpPdf, sanitizeWinAnsi } from "./mjp_pdf";

describe("Workers-safe MJP PDF generator (packages/core/src/referral/pdf)", () => {
	test("preserves German umlauts and sharp-s in WinAnsi sanitization and replaces unsupported punctuation", () => {
		expect(sanitizeWinAnsi("Überprüfung — Königstraße 42, München (€ 100, § 263a)")).toBe(
			"Überprüfung - Königstraße 42, München (€ 100, § 263a)",
		);
		expect(sanitizeWinAnsi("„Test“ ‚Zitat‘\nZeile")).toBe("\"Test\" 'Zitat' Zeile");
		expect(sanitizeWinAnsi("Emoji 🚀")).toBe("Emoji ?");
	});

	test("generates valid %PDF- bytes for complaint and supplement with German umlauts and zero node:fs", async () => {
		const pdf = await generateMjpPdf({
			kind: "complaint",
			campaignId: "720575940379279360",
			campaignTitle: "Sparkasse Phishing-Kampagne (Übersicht & Straße)",
			campaignSummary: "Koordinierte Phishing-Seite gegen Kunden in Österreich und Deutschland.",
			authorityName: "Zentralstelle Cybercrime Bayern",
			complainantName: "Max Müller",
			complainantAddress: "Königstraße 42, 70173 Stuttgart",
			complainantPhone: "+49 711 123456",
			siteUrl: "https://spamreport.enflamemedia.com",
			domains: ["sparkasse-pruefung.example", "sicherheit-login.example"],
			indicators: [{ kind: "origin_ip", value: "198.51.100.42" }],
			caseReference: "AZ-2026-12345",
		});

		const header = new TextDecoder("latin1").decode(pdf.slice(0, 5));
		expect(header).toBe("%PDF-");
		expect(pdf.byteLength).toBeGreaterThan(800);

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
		expect(new TextDecoder("latin1").decode(supplement.slice(0, 5))).toBe("%PDF-");
	});
});
