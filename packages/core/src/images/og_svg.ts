import { DEFAULT_SITE_URL } from "@phishing/shared";

let wasmInitPromise: Promise<void> | undefined;

export function escapeXml(raw: string): string {
	let cleaned = "";
	for (const ch of raw) {
		const code = ch.charCodeAt(0);
		if (code >= 0x20 && code !== 0x7f) {
			cleaned += ch;
		}
	}
	return cleaned
		.replace(/&/g, "&amp;")
		.replace(/</g, "&lt;")
		.replace(/>/g, "&gt;")
		.replace(/"/g, "&quot;")
		.replace(/'/g, "&apos;");
}

export interface BuildOgSvgInput {
	title: string;
	subtitle?: string;
	badge?: string;
	siteHost?: string;
}

export function buildOgSvg(input: BuildOgSvgInput): string {
	const title = escapeXml(input.title.slice(0, 90));
	const subtitle = escapeXml((input.subtitle ?? "").slice(0, 120));
	const badge = escapeXml((input.badge ?? "Phishing Support").slice(0, 40));
	const host = escapeXml(input.siteHost ?? new URL(DEFAULT_SITE_URL).host);

	return [
		'<svg xmlns="http://www.w3.org/2000/svg" width="1200" height="630" viewBox="0 0 1200 630">',
		'<rect width="1200" height="630" fill="#0f172a"/>',
		'<rect x="48" y="48" width="1104" height="534" rx="24" fill="#1e293b" stroke="#334155" stroke-width="2"/>',
		`<rect x="96" y="96" width="320" height="44" rx="22" fill="#0ea5e9" fill-opacity="0.18"/>`,
		`<text x="120" y="125" font-family="Geist, sans-serif" font-size="22" font-weight="600" fill="#38bdf8">${badge}</text>`,
		`<text x="96" y="250" font-family="Geist, sans-serif" font-size="48" font-weight="700" fill="#f8fafc">${title}</text>`,
		subtitle
			? `<text x="96" y="320" font-family="Geist, sans-serif" font-size="28" fill="#94a3b8">${subtitle}</text>`
			: "",
		`<text x="96" y="520" font-family="Geist, sans-serif" font-size="26" fill="#cbd5e1">${host}</text>`,
		"</svg>",
	]
		.filter(Boolean)
		.join("");
}

export interface RenderSvgToPngOptions {
	wasmModule?: WebAssembly.Module | Uint8Array | ArrayBuffer;
	fontBuffers?: Uint8Array[];
	width?: number;
}

/**
 * Isolated subpath (`@phishing/core/images/og`) lazy-importing `@resvg/resvg-wasm`
 * so `apps/worker-jobs` and `apps/worker-email` never bundle WASM overhead.
 */
export async function renderSvgToPng(svg: string, options: RenderSvgToPngOptions = {}): Promise<Uint8Array> {
	const resvg = await import("@resvg/resvg-wasm");
	if (!wasmInitPromise) {
		wasmInitPromise = resvg.initWasm(options.wasmModule as Parameters<typeof resvg.initWasm>[0]);
	}
	await wasmInitPromise;

	const renderer = new resvg.Resvg(svg, {
		fitTo: options.width ? { mode: "width", value: options.width } : undefined,
		font: options.fontBuffers
			? {
					fontBuffers: options.fontBuffers,
					loadSystemFonts: false,
				}
			: { loadSystemFonts: false },
	});
	const pngData = renderer.render();
	const bytes = pngData.asPng();
	return new Uint8Array(bytes);
}
