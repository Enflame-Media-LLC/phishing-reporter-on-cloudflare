export interface MjpPdfEvidenceImage {
	caption: string;
	mimeType: "image/png" | "image/jpeg";
	bytes: Uint8Array;
}

export interface GenerateMjpPdfInput {
	kind: "complaint" | "supplement";
	campaignId: string;
	campaignTitle: string;
	campaignSummary?: string | null;
	authorityName: string;
	complainantName: string;
	complainantAddress: string;
	complainantPhone?: string | null;
	siteUrl: string;
	generatedAt?: Date;
	domains: string[];
	indicators?: Array<{ kind: string; value: string }>;
	caseReference?: string | null;
	images?: MjpPdfEvidenceImage[];
}

/**
 * Sanitizes text to WinAnsi (ISO-8859-1 + Euro sign) supported natively by `pdf-lib` StandardFonts,
 * preserving all German umlauts and sharp-s (`ä`, `ö`, `ü`, `Ä`, `Ö`, `Ü`, `ß`, `§`, `€`) with zero `node:fs`.
 */
export function sanitizeWinAnsi(raw: string): string {
	let out = "";
	for (const ch of raw) {
		const code = ch.charCodeAt(0);
		if (code === 0x20ac || (code >= 0x20 && code <= 0x7e) || (code >= 0xa0 && code <= 0xff)) {
			out += ch;
		} else if (ch === "—" || ch === "–") {
			out += "-";
		} else if (ch === "„" || ch === "“" || ch === "”") {
			out += '"';
		} else if (ch === "‚" || ch === "‘" || ch === "’") {
			out += "'";
		} else if (ch === "\n" || ch === "\t") {
			out += " ";
		} else {
			out += "?";
		}
	}
	return out;
}

function wrapText(text: string, maxChars: number): string[] {
	const words = sanitizeWinAnsi(text).split(/\s+/).filter(Boolean);
	if (words.length === 0) return [""];
	const lines: string[] = [];
	let current = "";
	for (const word of words) {
		if (!current) {
			current = word;
		} else if (current.length + 1 + word.length <= maxChars) {
			current = `${current} ${word}`;
		} else {
			lines.push(current);
			current = word;
		}
	}
	if (current) lines.push(current);
	return lines;
}

/**
 * Generates a German criminal referral PDF (`Strafanzeige` or `Nachtrag`) using lazy-imported
 * `pdf-lib` without `node:fs`, keeping Worker cold-start overhead at zero for non-PDF requests.
 */
export async function generateMjpPdf(input: GenerateMjpPdfInput): Promise<Uint8Array> {
	const { PDFDocument, StandardFonts, rgb } = await import("pdf-lib");

	const pdfDoc = await PDFDocument.create();
	const regular = await pdfDoc.embedFont(StandardFonts.Helvetica);
	const bold = await pdfDoc.embedFont(StandardFonts.HelveticaBold);

	const generatedAt = input.generatedAt ?? new Date();
	const titleText =
		input.kind === "complaint"
			? `Strafanzeige wegen Phishing / Computerbetrug (Kampagne #${input.campaignId})`
			: `Nachtrag zur Strafanzeige (Kampagne #${input.campaignId})`;

	pdfDoc.setTitle(sanitizeWinAnsi(titleText));
	pdfDoc.setAuthor(sanitizeWinAnsi(input.complainantName));
	pdfDoc.setSubject(sanitizeWinAnsi(input.campaignTitle));
	pdfDoc.setCreationDate(generatedAt);

	const pageWidth = 595.28; // A4
	const pageHeight = 841.89;
	const margin = 50;
	let page = pdfDoc.addPage([pageWidth, pageHeight]);
	let y = pageHeight - margin;

	const ensureSpace = (needed: number) => {
		if (y - needed < margin) {
			page = pdfDoc.addPage([pageWidth, pageHeight]);
			y = pageHeight - margin;
		}
	};

	const drawHeading = (text: string, size = 14) => {
		ensureSpace(size + 14);
		page.drawText(sanitizeWinAnsi(text), {
			x: margin,
			y,
			size,
			font: bold,
			color: rgb(0.06, 0.09, 0.16),
		});
		y -= size + 10;
	};

	const drawParagraph = (text: string, size = 10.5) => {
		for (const line of wrapText(text, 82)) {
			ensureSpace(size + 6);
			page.drawText(line, {
				x: margin,
				y,
				size,
				font: regular,
				color: rgb(0.12, 0.16, 0.23),
			});
			y -= size + 5;
		}
		y -= 4;
	};

	drawHeading(titleText, 15);
	drawParagraph(
		`Datum: ${generatedAt.toISOString().slice(0, 10)} | Quelle: ${input.siteUrl}/campaigns/${input.campaignId}`,
		9.5,
	);
	if (input.caseReference) {
		drawParagraph(`Aktenzeichen: ${input.caseReference}`, 10);
	}

	drawHeading("Empfänger / Zuständige Behörde", 12);
	drawParagraph(input.authorityName);

	drawHeading("Anzeigenerstatter", 12);
	drawParagraph(
		[
			input.complainantName,
			input.complainantAddress,
			input.complainantPhone ? `Telefon: ${input.complainantPhone}` : "",
		]
			.filter(Boolean)
			.join(" | "),
	);

	drawHeading("Sachverhalt & Kampagnenübersicht", 12);
	drawParagraph(`Titel: ${input.campaignTitle}`);
	if (input.campaignSummary) {
		drawParagraph(input.campaignSummary);
	}
	drawParagraph(
		"Hiermit erstatten wir Strafanzeige wegen des Verdachts auf Computerbetrug (§ 263a StGB), Fälschung beweiserheblicher Daten (§ 269 StGB) sowie Ausspähen von Daten (§ 202a StGB) im Zusammenhang mit der dokumentierten Phishing-Infrastruktur.",
	);

	drawHeading(`Betroffene Domains & Ziele (${input.domains.length})`, 12);
	for (const domain of input.domains.slice(0, 80)) {
		drawParagraph(`- ${domain}`, 10);
	}

	if (input.indicators && input.indicators.length > 0) {
		drawHeading(`Technische Indikatoren (${input.indicators.length})`, 12);
		for (const ind of input.indicators.slice(0, 60)) {
			drawParagraph(`- [${ind.kind}] ${ind.value}`, 9.5);
		}
	}

	if (input.images && input.images.length > 0) {
		drawHeading("Beweisbilder / Screenshots", 12);
		for (const img of input.images.slice(0, 4)) {
			try {
				const embedded =
					img.mimeType === "image/png" ? await pdfDoc.embedPng(img.bytes) : await pdfDoc.embedJpg(img.bytes);
				const maxW = pageWidth - margin * 2;
				const scale = Math.min(1, maxW / embedded.width, 260 / embedded.height);
				const drawW = embedded.width * scale;
				const drawH = embedded.height * scale;
				ensureSpace(drawH + 28);
				drawParagraph(img.caption, 9.5);
				page.drawImage(embedded, { x: margin, y: y - drawH, width: drawW, height: drawH });
				y -= drawH + 14;
			} catch {
				drawParagraph(`[Bildanhang übersprungen: ${img.caption}]`, 9);
			}
		}
	}

	return pdfDoc.save();
}
