import { z } from "zod";
import { LIVE_INPUT } from "./input";

export const SCREEN_QUALITIES = ["low", "high"] as const;
export type ScreenQuality = (typeof SCREEN_QUALITIES)[number];

/** Largest message a viewer may send (64 KiB); larger messages close the WebSocket with 1009. */
export const MAX_CLIENT_MESSAGE = 64 * 1024;

export const VIEWER_ID_RE = /^[A-Za-z0-9-]{16,64}$/;

export function isValidViewerId(viewerId: string | null | undefined): viewerId is string {
	return typeof viewerId === "string" && VIEWER_ID_RE.test(viewerId);
}

export const CLIENT_MESSAGE = z.discriminatedUnion("type", [
	z.object({ type: z.literal("quality"), quality: z.enum(SCREEN_QUALITIES) }),
	z.object({ type: z.literal("take"), id: z.number().int().nonnegative() }),
	z.object({
		type: z.literal("release"),
		id: z.number().int().nonnegative(),
		note: z.string().max(1_000).optional(),
	}),
	z.object({
		type: z.literal("message"),
		id: z.number().int().nonnegative(),
		text: z.string().min(1).max(2_000),
	}),
	z.object({
		type: z.literal("input"),
		inputs: z.array(LIVE_INPUT).min(1).max(64),
	}),
]);

export type ClientMessage = z.infer<typeof CLIENT_MESSAGE>;

export type CommandReply = { type: "reply"; id: number } & (
	| { ok: true }
	| { ok: false; status: number; error: string }
);

export type VisitControlEvent = {
	type: "control";
	driver: string | null;
	viewers: number;
};

export type ServerMessage =
	| (VisitControlEvent & { you: boolean })
	| CommandReply
	| { type: "refused"; status: number; error: string }
	| { type: "end" };

export interface FrameMeta {
	url: string;
	width: number;
	height: number;
}

export function liveSocketPath(submissionId: string, viewer: string, quality: ScreenQuality = "high"): string {
	return `/api/live/${encodeURIComponent(submissionId)}/socket?${new URLSearchParams({ viewer, quality })}`;
}

/** Wire format: 4-byte big-endian metadata byte length + UTF-8 JSON metadata + raw JPEG bytes. */
export function encodeFrame(meta: FrameMeta, jpeg: Uint8Array): Uint8Array {
	const head = new TextEncoder().encode(JSON.stringify(meta));
	const packet = new Uint8Array(4 + head.length + jpeg.length);
	new DataView(packet.buffer).setUint32(0, head.length, false);
	packet.set(head, 4);
	packet.set(jpeg, 4 + head.length);
	return packet;
}

export function decodeFrame(data: ArrayBuffer): { meta: FrameMeta; jpeg: Uint8Array } | undefined {
	if (data.byteLength < 4) return undefined;
	const length = new DataView(data).getUint32(0, false);
	if (4 + length > data.byteLength) return undefined;
	try {
		const meta = JSON.parse(new TextDecoder().decode(new Uint8Array(data, 4, length))) as Partial<FrameMeta>;
		if (!(Number(meta.width) > 0) || !(Number(meta.height) > 0)) return undefined;
		return {
			meta: {
				url: typeof meta.url === "string" ? meta.url : "",
				width: Number(meta.width),
				height: Number(meta.height),
			},
			jpeg: new Uint8Array(data, 4 + length),
		};
	} catch {
		return undefined;
	}
}
