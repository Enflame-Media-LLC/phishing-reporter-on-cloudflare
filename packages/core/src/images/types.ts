export const MAX_INPUT_PIXELS = 40_000_000;
export const MAX_EMAIL_ATTACHMENTS_RAW_BYTES = 9 * 1024 * 1024;
export const MIN_SCREENSHOT_BUDGET_BYTES = 16 * 1024;

export type ImageFormat = "png" | "jpeg" | "webp" | "gif" | "ico";

export interface ImageHeaderInfo {
	format: ImageFormat;
	width: number;
	height: number;
	pixels: number;
	bytes: number;
}

export class InvalidImageError extends Error {
	constructor(message: string) {
		super(message);
		this.name = "InvalidImageError";
	}
}

export interface FitImageOptions {
	maxWidth?: number;
	maxHeight?: number;
	format?: "png" | "jpeg" | "webp";
	quality?: number;
	maxBytes?: number;
}

export interface FitImageResult {
	bytes: Uint8Array;
	format: ImageFormat;
	width: number;
	height: number;
	transformed: boolean;
	passes: number;
}

export interface ImageProcessor {
	inspect(bytes: Uint8Array): ImageHeaderInfo;
	fitImage(bytes: Uint8Array, options?: FitImageOptions): Promise<FitImageResult>;
	normalizeFavicon(bytes: Uint8Array, size?: number): Promise<FitImageResult>;
}
