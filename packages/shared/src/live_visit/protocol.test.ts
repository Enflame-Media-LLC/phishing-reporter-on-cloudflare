import { describe, expect, test } from "vitest";
import {
	CLIENT_MESSAGE,
	CTRL,
	decodeFrame,
	encodeFrame,
	isValidViewerId,
	keyAllowed,
	LIVE_INPUT,
	liveSocketPath,
	MAX_CLIENT_MESSAGE,
} from "./index";

describe("Live visit wire protocol (packages/shared/src/live_visit)", () => {
	test("encodeFrame / decodeFrame round-trip binary JPEG packets cleanly", () => {
		const jpeg = new Uint8Array([0xff, 0xd8, 0xff, 0xe0, 1, 2, 3, 0xff, 0xd9]);
		const packet = encodeFrame({ url: "https://evil.example/login", width: 1280, height: 720 }, jpeg);
		const decoded = decodeFrame(packet.buffer.slice(packet.byteOffset, packet.byteOffset + packet.byteLength));
		expect(decoded).toBeDefined();
		expect(decoded!.meta).toEqual({ url: "https://evil.example/login", width: 1280, height: 720 });
		expect(decoded!.jpeg).toEqual(jpeg);

		expect(decodeFrame(new ArrayBuffer(2))).toBeUndefined();
		const truncated = new Uint8Array(6);
		new DataView(truncated.buffer).setUint32(0, 100);
		expect(decodeFrame(truncated.buffer)).toBeUndefined();
	});

	test("validates viewer IDs, LIVE_INPUT, CLIENT_MESSAGE, keyAllowed, and liveSocketPath", () => {
		expect(MAX_CLIENT_MESSAGE).toBe(64 * 1024);
		expect(isValidViewerId("viewer-abcdef0123456789")).toBe(true);
		expect(isValidViewerId("short")).toBe(false);
		expect(isValidViewerId("bad$chars-0123456789")).toBe(false);

		expect(LIVE_INPUT.parse({ type: "pointer", phase: "down", x: 100, y: 200 })).toMatchObject({
			type: "pointer",
			button: "left",
			clickCount: 1,
		});
		expect(CLIENT_MESSAGE.parse({ type: "take", id: 1 })).toEqual({ type: "take", id: 1 });
		expect(CLIENT_MESSAGE.parse({ type: "quality", quality: "high" })).toEqual({ type: "quality", quality: "high" });
		expect(CLIENT_MESSAGE.safeParse({ type: "unknown" }).success).toBe(false);

		expect(keyAllowed("a", CTRL)).toBe(true);
		expect(keyAllowed("w", CTRL)).toBe(false);
		expect(keyAllowed("Enter", 0)).toBe(true);

		expect(liveSocketPath("720575940379279361", "viewer-abcdef0123456789", "low")).toBe(
			"/api/live/720575940379279361/socket?viewer=viewer-abcdef0123456789&quality=low",
		);
	});
});
