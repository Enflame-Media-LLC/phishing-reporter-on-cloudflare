import { inspectImageHeader } from "./header_inspect";
import {
	type FitImageOptions,
	type FitImageResult,
	type ImageFormat,
	type ImageProcessor,
	MAX_EMAIL_ATTACHMENTS_RAW_BYTES,
	MIN_SCREENSHOT_BUDGET_BYTES,
} from "./types";

function formatToMime(format: "png" | "jpeg" | "webp"): "image/png" | "image/jpeg" | "image/webp" {
	switch (format) {
		case "png":
			return "image/png";
		case "jpeg":
			return "image/jpeg";
		case "webp":
			return "image/webp";
	}
}

function bytesToReadableStream(bytes: Uint8Array): ReadableStream<Uint8Array> {
	const copy = new Uint8Array(bytes.byteLength);
	copy.set(bytes);
	return new ReadableStream<Uint8Array>({
		start(controller) {
			controller.enqueue(copy);
			controller.close();
		},
	});
}

/**
 * Cost-conscious Cloudflare Images adapter:
 * - Always runs pure-TS `inspectImageHeader` FIRST (blocks >40MP bombs with 0 billing).
 * - Bypasses `env.IMAGES` completely (0 calls) when image already fits dimension/format/byte budgets.
 * - Executes at most 2 `env.IMAGES` passes when resizing/compressing.
 */
export function createCloudflareImageProcessor(imagesBinding: ImagesBinding): ImageProcessor {
	async function runSinglePass(
		bytes: Uint8Array,
		opts: { width?: number; height?: number; format: "png" | "jpeg" | "webp"; quality: number },
	): Promise<Uint8Array> {
		const stream = bytesToReadableStream(bytes);
		let pipeline = imagesBinding.input(stream);
		if (opts.width || opts.height) {
			pipeline = pipeline.transform({
				width: opts.width,
				height: opts.height,
				fit: "scale-down",
			});
		}
		const out = await pipeline.output({
			format: formatToMime(opts.format),
			quality: opts.quality,
		});
		const res = out.response();
		return new Uint8Array(await res.arrayBuffer());
	}

	return {
		inspect(bytes: Uint8Array) {
			return inspectImageHeader(bytes);
		},

		async fitImage(bytes: Uint8Array, options: FitImageOptions = {}): Promise<FitImageResult> {
			const meta = inspectImageHeader(bytes);
			const targetFormat: "png" | "jpeg" | "webp" =
				options.format ?? (meta.format === "jpeg" || meta.format === "webp" ? meta.format : "png");
			const withinWidth = options.maxWidth === undefined || meta.width <= options.maxWidth;
			const withinHeight = options.maxHeight === undefined || meta.height <= options.maxHeight;
			const withinBytes = options.maxBytes === undefined || bytes.byteLength <= options.maxBytes;
			const formatMatches = options.format === undefined || meta.format === options.format;

			// Zero-cost pass-through when already compliant
			if (withinWidth && withinHeight && withinBytes && formatMatches) {
				return {
					bytes,
					format: meta.format,
					width: meta.width,
					height: meta.height,
					transformed: false,
					passes: 0,
				};
			}

			// Pass 1: scale to requested bounds at initial quality
			const pass1Quality = options.quality ?? 85;
			const pass1Bytes = await runSinglePass(bytes, {
				width: options.maxWidth,
				height: options.maxHeight,
				format: targetFormat,
				quality: pass1Quality,
			});
			const pass1Meta = inspectImageHeader(pass1Bytes);

			if (options.maxBytes === undefined || pass1Bytes.byteLength <= options.maxBytes) {
				return {
					bytes: pass1Bytes,
					format: pass1Meta.format as ImageFormat,
					width: pass1Meta.width,
					height: pass1Meta.height,
					transformed: true,
					passes: 1,
				};
			}

			// Pass 2 (strictly bounded at <=2 passes): shrink dimensions proportionally and lower quality
			const ratio = Math.max(0.35, Math.min(0.85, Math.sqrt(options.maxBytes / pass1Bytes.byteLength)));
			const pass2Bytes = await runSinglePass(bytes, {
				width: Math.max(64, Math.floor(pass1Meta.width * ratio)),
				height: Math.max(64, Math.floor(pass1Meta.height * ratio)),
				format: targetFormat,
				quality: Math.max(45, Math.min(70, pass1Quality - 20)),
			});
			const pass2Meta = inspectImageHeader(pass2Bytes);

			return {
				bytes: pass2Bytes,
				format: pass2Meta.format as ImageFormat,
				width: pass2Meta.width,
				height: pass2Meta.height,
				transformed: true,
				passes: 2,
			};
		},

		async normalizeFavicon(bytes: Uint8Array, size = 64): Promise<FitImageResult> {
			return this.fitImage(bytes, {
				maxWidth: size,
				maxHeight: size,
				format: "png",
				quality: 90,
				maxBytes: 32 * 1024,
			});
		},
	};
}

export async function fitEmailAttachmentImage(
	bytes: Uint8Array,
	processor: ImageProcessor,
	maxBytes: number = MAX_EMAIL_ATTACHMENTS_RAW_BYTES,
): Promise<FitImageResult> {
	const budget = Math.max(MIN_SCREENSHOT_BUDGET_BYTES, maxBytes);
	return processor.fitImage(bytes, {
		maxWidth: 1600,
		maxHeight: 2400,
		format: "jpeg",
		quality: 82,
		maxBytes: budget,
	});
}

export async function fitRequestImages(
	images: readonly Uint8Array[],
	processor: ImageProcessor,
	options: { maxWidth?: number; maxHeight?: number; maxBytesPerImage?: number } = {},
): Promise<FitImageResult[]> {
	const results: FitImageResult[] = [];
	for (const img of images) {
		results.push(
			await processor.fitImage(img, {
				maxWidth: options.maxWidth ?? 1440,
				maxHeight: options.maxHeight ?? 1440,
				maxBytes: options.maxBytesPerImage ?? 1024 * 1024,
			}),
		);
	}
	return results;
}
