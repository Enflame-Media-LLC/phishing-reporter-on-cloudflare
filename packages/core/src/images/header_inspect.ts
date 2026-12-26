import { type ImageFormat, type ImageHeaderInfo, InvalidImageError, MAX_INPUT_PIXELS } from "./types";

function validateDimensions(format: ImageFormat, width: number, height: number, bytes: number): ImageHeaderInfo {
	if (!Number.isInteger(width) || !Number.isInteger(height) || width <= 0 || height <= 0) {
		throw new InvalidImageError(`Invalid ${format} image dimensions: ${width}x${height}`);
	}
	const pixels = width * height;
	if (pixels > MAX_INPUT_PIXELS) {
		throw new InvalidImageError(
			`Image pixel count (${pixels}) exceeds MAX_INPUT_PIXELS (${MAX_INPUT_PIXELS}) decompression-bomb limit.`,
		);
	}
	return { format, width, height, pixels, bytes };
}

function parsePng(bytes: Uint8Array): ImageHeaderInfo | null {
	if (bytes.byteLength < 24) return null;
	if (
		bytes[0] !== 0x89 ||
		bytes[1] !== 0x50 ||
		bytes[2] !== 0x4e ||
		bytes[3] !== 0x47 ||
		bytes[4] !== 0x0d ||
		bytes[5] !== 0x0a ||
		bytes[6] !== 0x1a ||
		bytes[7] !== 0x0a
	) {
		return null;
	}
	if (bytes[12] !== 0x49 || bytes[13] !== 0x48 || bytes[14] !== 0x44 || bytes[15] !== 0x52) {
		throw new InvalidImageError("PNG missing IHDR header chunk.");
	}
	const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
	const width = view.getUint32(16, false);
	const height = view.getUint32(20, false);
	return validateDimensions("png", width, height, bytes.byteLength);
}

function parseGif(bytes: Uint8Array): ImageHeaderInfo | null {
	if (bytes.byteLength < 10) return null;
	const header = String.fromCharCode(bytes[0]!, bytes[1]!, bytes[2]!, bytes[3]!, bytes[4]!, bytes[5]!);
	if (header !== "GIF87a" && header !== "GIF89a") return null;
	const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
	return validateDimensions("gif", view.getUint16(6, true), view.getUint16(8, true), bytes.byteLength);
}

function parseIco(bytes: Uint8Array): ImageHeaderInfo | null {
	if (bytes.byteLength < 22) return null;
	const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
	if (view.getUint16(0, true) !== 0 || view.getUint16(2, true) !== 1) return null;
	const count = view.getUint16(4, true);
	if (count < 1) throw new InvalidImageError("ICO contains zero icon entries.");
	let maxW = 0;
	let maxH = 0;
	for (let i = 0; i < count && 6 + (i + 1) * 16 <= bytes.byteLength; i++) {
		const base = 6 + i * 16;
		const w = bytes[base] === 0 ? 256 : bytes[base]!;
		const h = bytes[base + 1] === 0 ? 256 : bytes[base + 1]!;
		if (w * h > maxW * maxH) {
			maxW = w;
			maxH = h;
		}
	}
	return validateDimensions("ico", maxW, maxH, bytes.byteLength);
}

function parseWebp(bytes: Uint8Array): ImageHeaderInfo | null {
	if (bytes.byteLength < 30) return null;
	const riff = String.fromCharCode(bytes[0]!, bytes[1]!, bytes[2]!, bytes[3]!);
	const webp = String.fromCharCode(bytes[8]!, bytes[9]!, bytes[10]!, bytes[11]!);
	if (riff !== "RIFF" || webp !== "WEBP") return null;
	const chunk = String.fromCharCode(bytes[12]!, bytes[13]!, bytes[14]!, bytes[15]!);
	const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);

	if (chunk === "VP8X") {
		const width = 1 + (bytes[24]! | (bytes[25]! << 8) | (bytes[26]! << 16));
		const height = 1 + (bytes[27]! | (bytes[28]! << 8) | (bytes[29]! << 16));
		return validateDimensions("webp", width, height, bytes.byteLength);
	}
	if (chunk === "VP8 " && bytes.byteLength >= 30) {
		const width = view.getUint16(26, true) & 0x3fff;
		const height = view.getUint16(28, true) & 0x3fff;
		return validateDimensions("webp", width, height, bytes.byteLength);
	}
	if (chunk === "VP8L" && bytes.byteLength >= 25) {
		const bits = view.getUint32(21, true);
		const width = (bits & 0x3fff) + 1;
		const height = ((bits >> 14) & 0x3fff) + 1;
		return validateDimensions("webp", width, height, bytes.byteLength);
	}
	throw new InvalidImageError(`Unsupported WebP chunk type: ${chunk}`);
}

function parseJpeg(bytes: Uint8Array): ImageHeaderInfo | null {
	if (bytes.byteLength < 4 || bytes[0] !== 0xff || bytes[1] !== 0xd8) return null;
	const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
	let offset = 2;
	while (offset + 4 <= bytes.byteLength) {
		if (bytes[offset] !== 0xff) {
			throw new InvalidImageError("Corrupted JPEG marker stream.");
		}
		while (offset < bytes.byteLength && bytes[offset] === 0xff) offset++;
		if (offset >= bytes.byteLength) break;
		const marker = bytes[offset]!;
		offset++;
		if (marker === 0xd9 || marker === 0xda) break; // EOI or SOS
		if (offset + 2 > bytes.byteLength) break;
		const segmentLength = view.getUint16(offset, false);
		if (segmentLength < 2 || offset + segmentLength > bytes.byteLength) {
			throw new InvalidImageError("Truncated JPEG segment.");
		}
		// SOF0..SOF3, SOF5..SOF7, SOF9..SOF11, SOF13..SOF15
		const isSof =
			(marker >= 0xc0 && marker <= 0xc3) ||
			(marker >= 0xc5 && marker <= 0xc7) ||
			(marker >= 0xc9 && marker <= 0xcb) ||
			(marker >= 0xcd && marker <= 0xcf);
		if (isSof && segmentLength >= 7) {
			const height = view.getUint16(offset + 3, false);
			const width = view.getUint16(offset + 5, false);
			return validateDimensions("jpeg", width, height, bytes.byteLength);
		}
		offset += segmentLength;
	}
	throw new InvalidImageError("JPEG header missing SOF dimension segment.");
}

/**
 * Pure TypeScript binary header inspector for PNG, JPEG, WebP, GIF, and ICO.
 * Runs in O(1) header bytes BEFORE invoking Cloudflare Images or WASM to block decompression bombs.
 */
export function inspectImageHeader(bytes: Uint8Array): ImageHeaderInfo {
	if (bytes.byteLength < 10) {
		throw new InvalidImageError("Image payload is too short to contain a valid header.");
	}
	const result = parsePng(bytes) ?? parseJpeg(bytes) ?? parseWebp(bytes) ?? parseGif(bytes) ?? parseIco(bytes);
	if (!result) {
		throw new InvalidImageError("Unsupported or unrecognized image format.");
	}
	return result;
}
