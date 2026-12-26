/**
 * Capture-time browser address bar SVG overlay builder.
 * Strictly XML-escapes the URL so malicious phishing URLs containing `<script>` or quotes
 * cannot inject markup into the rendered address bar banner.
 */

const MIN_BAR_WIDTH = 320;
const MAX_BAR_WIDTH = 4096;
const DEFAULT_BAR_HEIGHT = 44;
const DEFAULT_MAX_URL_CHARS = 110;

export function escapeXml(raw: string): string {
	return raw
		.replace(/&/g, "&amp;")
		.replace(/</g, "&lt;")
		.replace(/>/g, "&gt;")
		.replace(/"/g, "&quot;")
		.replace(/'/g, "&#39;");
}

export function truncateAddressBarUrl(rawUrl: string, maxChars = DEFAULT_MAX_URL_CHARS): string {
	const cleaned = Array.from(rawUrl)
		.filter((ch) => {
			const code = ch.charCodeAt(0);
			return code >= 0x20 && code !== 0x7f;
		})
		.join("")
		.trim();
	if (cleaned.length <= maxChars) return cleaned;
	return `${cleaned.slice(0, Math.max(1, maxChars - 1))}…`;
}

export interface AddressBarOverlayOptions {
	height?: number;
	secure?: boolean;
	maxUrlChars?: number;
}

export function buildAddressBarOverlaySvg(url: string, width: number, options?: AddressBarOverlayOptions): string {
	const clampedWidth = Math.min(MAX_BAR_WIDTH, Math.max(MIN_BAR_WIDTH, Math.round(width)));
	const height = Math.max(32, Math.round(options?.height ?? DEFAULT_BAR_HEIGHT));
	const displayUrl = truncateAddressBarUrl(url, options?.maxUrlChars ?? DEFAULT_MAX_URL_CHARS);
	const escapedUrl = escapeXml(displayUrl);
	const isSecure = options?.secure ?? displayUrl.toLowerCase().startsWith("https://");

	const pillX = 76;
	const pillY = Math.round((height - 28) / 2);
	const pillWidth = Math.max(120, clampedWidth - pillX - 16);
	const textY = Math.round(height / 2 + 5);
	const badgeColor = isSecure ? "#16a34a" : "#dc2626";
	const badgeLabel = isSecure ? "HTTPS" : "HTTP";

	return [
		`<svg xmlns="http://www.w3.org/2000/svg" width="${clampedWidth}" height="${height}" viewBox="0 0 ${clampedWidth} ${height}">`,
		`<rect x="0" y="0" width="${clampedWidth}" height="${height}" fill="#1f2937"/>`,
		`<circle cx="20" cy="${Math.round(height / 2)}" r="5" fill="#ef4444"/>`,
		`<circle cx="38" cy="${Math.round(height / 2)}" r="5" fill="#f59e0b"/>`,
		`<circle cx="56" cy="${Math.round(height / 2)}" r="5" fill="#22c55e"/>`,
		`<rect x="${pillX}" y="${pillY}" width="${pillWidth}" height="28" rx="14" fill="#111827" stroke="#374151" stroke-width="1"/>`,
		`<rect x="${pillX + 10}" y="${pillY + 5}" width="44" height="18" rx="9" fill="${badgeColor}"/>`,
		`<text x="${pillX + 32}" y="${pillY + 18}" text-anchor="middle" font-family="monospace" font-size="10" font-weight="700" fill="#ffffff">${badgeLabel}</text>`,
		`<text x="${pillX + 64}" y="${textY}" font-family="ui-monospace, SFMono-Regular, Menlo, monospace" font-size="13" fill="#f3f4f6">${escapedUrl}</text>`,
		`</svg>`,
	].join("");
}
