import type { ImageProcessor } from "../images/types";
import type { MailAttachment } from "./mime_composer";

export const DEFAULT_MAIL_BUDGET_BYTES = 9 * 1024 * 1024; // 9 MiB
export const STRICT_MAIL_BUDGET_BYTES = 6 * 1024 * 1024; // 6 MiB

export interface PrioritizedAttachment extends MailAttachment {
	priority?: number;
}

export interface AttachmentPolicyOptions {
	maxTotalBytes?: number;
	refuseAttachedFiles?: boolean;
	imageProcessor?: ImageProcessor;
	maxImageBytes?: number;
}

export interface AttachmentPolicyResult {
	attachments: MailAttachment[];
	droppedCount: number;
	totalBytes: number;
	refusedAll: boolean;
}

function contentLength(content: Uint8Array | string): number {
	return typeof content === "string" ? new TextEncoder().encode(content).byteLength : content.byteLength;
}

/**
 * Enforces 9 MiB / 6 MiB outbound attachment size budgets using `ImageProcessor` (`PSH-7`,
 * `<= 2` transform passes, zero `sharp`) and supports `REFUSE_ATTACHED_FILES` plain-text fallback.
 */
export async function applyAttachmentPolicy(
	attachments: readonly PrioritizedAttachment[],
	options: AttachmentPolicyOptions = {},
): Promise<AttachmentPolicyResult> {
	if (options.refuseAttachedFiles) {
		return {
			attachments: [],
			droppedCount: attachments.length,
			totalBytes: 0,
			refusedAll: true,
		};
	}

	const budget = options.maxTotalBytes ?? DEFAULT_MAIL_BUDGET_BYTES;
	const maxImageBytes = options.maxImageBytes ?? 1024 * 1024;
	const sorted = [...attachments].sort((a, b) => (a.priority ?? 100) - (b.priority ?? 100));

	const kept: MailAttachment[] = [];
	let totalBytes = 0;
	let droppedCount = 0;

	for (const item of sorted) {
		let candidate: MailAttachment = {
			filename: item.filename,
			contentType: item.contentType,
			content: item.content,
			contentDisposition: item.contentDisposition,
			extraHeaders: item.extraHeaders,
		};

		const isImage = item.contentType.toLowerCase().startsWith("image/");
		const rawSize = contentLength(item.content);
		if (isImage && rawSize > maxImageBytes && options.imageProcessor && item.content instanceof Uint8Array) {
			const fitted = await options.imageProcessor.fitImage(item.content, {
				maxWidth: 1600,
				maxHeight: 1600,
				maxBytes: maxImageBytes,
				format: "jpeg",
			});
			candidate = {
				...candidate,
				content: fitted.bytes,
				contentType: `image/${fitted.format}`,
			};
		}

		const nextSize = contentLength(candidate.content);
		if (totalBytes + nextSize > budget) {
			droppedCount++;
			continue;
		}
		kept.push(candidate);
		totalBytes += nextSize;
	}

	return {
		attachments: kept,
		droppedCount,
		totalBytes,
		refusedAll: false,
	};
}
