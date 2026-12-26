import { readFileSync } from "node:fs";
import { createRequire } from "node:module";
import { resolve } from "node:path";
import { describe, expect, test } from "vitest";
import {
	createCloudflareImageProcessor,
	fitEmailAttachmentImage,
	fitRequestImages,
	inspectImageHeader,
	InvalidImageError,
	MAX_INPUT_PIXELS,
} from "./index";
import { buildOgSvg, renderSvgToPng } from "./og_svg";

function makePngHeader(width: number, height: number, extraBytes = 0): Uint8Array {
	const buf = new Uint8Array(24 + extraBytes);
	// PNG signature
	buf.set([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a], 0);
	// IHDR chunk length (13) + "IHDR"
	buf.set([0x00, 0x00, 0x00, 0x0d, 0x49, 0x48, 0x44, 0x52], 8);
	const view = new DataView(buf.buffer);
	view.setUint32(16, width, false);
	view.setUint32(20, height, false);
	return buf;
}

function makeGifHeader(width: number, height: number): Uint8Array {
	const buf = new Uint8Array(10);
	buf.set(new TextEncoder().encode("GIF89a"), 0);
	const view = new DataView(buf.buffer);
	view.setUint16(6, width, true);
	view.setUint16(8, height, true);
	return buf;
}

function makeIcoHeader(width: number, height: number): Uint8Array {
	const buf = new Uint8Array(22);
	const view = new DataView(buf.buffer);
	view.setUint16(0, 0, true);
	view.setUint16(2, 1, true); // ICO type
	view.setUint16(4, 1, true); // 1 image
	buf[6] = width === 256 ? 0 : width;
	buf[7] = height === 256 ? 0 : height;
	return buf;
}

function makeJpegHeader(width: number, height: number): Uint8Array {
	const buf = new Uint8Array(19);
	buf.set([0xff, 0xd8, 0xff, 0xc0, 0x00, 0x0b, 0x08], 0);
	const view = new DataView(buf.buffer);
	view.setUint16(7, height, false);
	view.setUint16(9, width, false);
	return buf;
}

function makeWebpVp8xHeader(width: number, height: number): Uint8Array {
	const buf = new Uint8Array(30);
	buf.set(new TextEncoder().encode("RIFF"), 0);
	buf.set(new TextEncoder().encode("WEBPVP8X"), 8);
	const w = width - 1;
	const h = height - 1;
	buf[24] = w & 0xff;
	buf[25] = (w >> 8) & 0xff;
	buf[26] = (w >> 16) & 0xff;
	buf[27] = h & 0xff;
	buf[28] = (h >> 8) & 0xff;
	buf[29] = (h >> 16) & 0xff;
	return buf;
}

describe("Pure-TS image header inspection & decompression-bomb guard", () => {
	test("parses PNG, JPEG, WebP, GIF, and ICO headers and blocks > 40MP decompression bombs", () => {
		expect(MAX_INPUT_PIXELS).toBe(40_000_000);
		expect(inspectImageHeader(makePngHeader(800, 600))).toMatchObject({ format: "png", width: 800, height: 600 });
		expect(inspectImageHeader(makeJpegHeader(1280, 720))).toMatchObject({ format: "jpeg", width: 1280, height: 720 });
		expect(inspectImageHeader(makeWebpVp8xHeader(640, 480))).toMatchObject({ format: "webp", width: 640, height: 480 });
		expect(inspectImageHeader(makeGifHeader(320, 240))).toMatchObject({ format: "gif", width: 320, height: 240 });
		expect(inspectImageHeader(makeIcoHeader(64, 64))).toMatchObject({ format: "ico", width: 64, height: 64 });

		// 10000 x 10000 = 100,000,000 pixels > 40,000,000 limit
		expect(() => inspectImageHeader(makePngHeader(10_000, 10_000))).toThrow(InvalidImageError);
		expect(() => inspectImageHeader(new Uint8Array([1, 2, 3]))).toThrow(InvalidImageError);
	});
});

describe("Cloudflare Images skip-when-fits and <=2 pass budget", () => {
	test("calls env.IMAGES 0 times when image already fits and at most 2 times when oversized", async () => {
		let transformCalls = 0;
		const mockImages = {
			input() {
				transformCalls++;
				return {
					transform() {
						return this;
					},
					async output({ format }: { format: string }) {
						const outBytes =
							format === "image/jpeg"
								? makeJpegHeader(600, 400)
								: makePngHeader(600, 400, transformCalls === 1 ? 500 : 10);
						return {
							response: () =>
								new Response(outBytes, {
									headers: { "Content-Type": format },
								}),
						};
					},
				};
			},
		} as unknown as ImagesBinding;

		const processor = createCloudflareImageProcessor(mockImages);

		// Decompression bomb rejected BEFORE calling env.IMAGES!
		await expect(
			processor.fitImage(makePngHeader(10_000, 10_000), { maxWidth: 1200, maxHeight: 1200 }),
		).rejects.toThrow(InvalidImageError);
		expect(transformCalls).toBe(0);

		// Already-compliant image bypasses env.IMAGES completely (0 billable calls!)
		const compliant = makePngHeader(400, 300);
		const passedThrough = await processor.fitImage(compliant, {
			maxWidth: 1200,
			maxHeight: 1200,
			format: "png",
			maxBytes: 100_000,
		});
		expect(passedThrough.transformed).toBe(false);
		expect(passedThrough.bytes).toEqual(compliant);
		expect(transformCalls).toBe(0);

		// Oversized image triggers at most 2 env.IMAGES passes
		const oversized = makePngHeader(2400, 1800, 1000);
		const resized = await processor.fitImage(oversized, {
			maxWidth: 800,
			maxHeight: 800,
			format: "png",
			maxBytes: 100,
		});
		expect(resized.transformed).toBe(true);
		expect(transformCalls).toBeLessThanOrEqual(2);
		expect(transformCalls).toBeGreaterThanOrEqual(1);

		// Ported helper contracts
		const emailImg = await fitEmailAttachmentImage(makePngHeader(400, 300), processor, 100_000);
		expect(emailImg.bytes.byteLength).toBeLessThanOrEqual(100_000);
		const reqImgs = await fitRequestImages([makePngHeader(400, 300)], processor);
		expect(reqImgs).toHaveLength(1);
	});
});

describe("Isolated OG SVG/WASM renderer (@phishing/core/images/og)", () => {
	test("XML-escapes untrusted strings in buildOgSvg and renders valid PNG via resvg-wasm", async () => {
		const svg = buildOgSvg({
			title: "<script>alert(\"xss\")</script> & 'test'",
			subtitle: "https://evil.example/login?a=1&b=2",
			badge: "Reported Phishing",
		});
		expect(svg).not.toContain("<script>");
		expect(svg).toContain("&lt;script&gt;");
		expect(svg).toContain("&amp;");
		expect(svg).toContain("spamreport.enflamemedia.com");

		const fontBytes = new Uint8Array(readFileSync(resolve(import.meta.dirname, "../../assets/fonts/og-sans.ttf")));
		expect(fontBytes.byteLength).toBeLessThan(150 * 1024);

		const require = createRequire(import.meta.url);
		const wasmBytes = new Uint8Array(readFileSync(require.resolve("@resvg/resvg-wasm/index_bg.wasm")));
		const png = await renderSvgToPng(svg, { wasmModule: wasmBytes, fontBuffers: [fontBytes] });
		const meta = inspectImageHeader(png);
		expect(meta.format).toBe("png");
		expect(meta.width).toBe(1200);
		expect(meta.height).toBe(630);
	});
});
