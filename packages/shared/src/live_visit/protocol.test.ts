import { describe, expect, test } from "vitest";
import {
	ALT,
	CLIENT_MESSAGE,
	CTRL,
	decodeFrame,
	encodeFrame,
	isValidViewerId,
	keyAllowed,
	LIVE_INPUT,
	liveSocketPath,
	MAX_CLIENT_MESSAGE,
	META,
	SHIFT,
	SYNTHETIC_FIELDS,
} from "./index";

describe("Live visit wire protocol (packages/shared/src/live_visit)", () => {
	test("encodeFrame / decodeFrame round-trip binary JPEG packets and reject malformed payloads", () => {
		const jpeg = new Uint8Array([0xff, 0xd8, 0xff, 0xe0, 1, 2, 3, 0xff, 0xd9]);
		const packet = encodeFrame({ url: "https://evil.example/login", width: 1280, height: 720 }, jpeg);
		const decoded = decodeFrame(packet.buffer.slice(packet.byteOffset, packet.byteOffset + packet.byteLength));
		expect(decoded).toBeDefined();
		expect(decoded!.meta).toEqual({ url: "https://evil.example/login", width: 1280, height: 720 });
		expect(decoded!.jpeg).toEqual(jpeg);

		// Too short (< 4 bytes) and exact 4 bytes with metaLen=0 (invalid JSON)
		expect(decodeFrame(new ArrayBuffer(0))).toBeUndefined();
		expect(decodeFrame(new ArrayBuffer(3))).toBeUndefined();
		expect(decodeFrame(new ArrayBuffer(4))).toBeUndefined();

		// Truncated header length > payload
		const truncated = new Uint8Array(6);
		new DataView(truncated.buffer).setUint32(0, 100);
		expect(decodeFrame(truncated.buffer)).toBeUndefined();

		// Invalid JSON inside header
		const badJsonMeta = new TextEncoder().encode("{bad");
		const badJsonBuf = new Uint8Array(4 + badJsonMeta.byteLength);
		new DataView(badJsonBuf.buffer).setUint32(0, badJsonMeta.byteLength);
		badJsonBuf.set(badJsonMeta, 4);
		expect(decodeFrame(badJsonBuf.buffer)).toBeUndefined();

		// Invalid width / height boundaries (<= 0) and non-string url fallback
		const makeRawPacket = (metaObj: Record<string, unknown>) => {
			const metaBytes = new TextEncoder().encode(JSON.stringify(metaObj));
			const buf = new Uint8Array(4 + metaBytes.byteLength + 2);
			new DataView(buf.buffer).setUint32(0, metaBytes.byteLength);
			buf.set(metaBytes, 4);
			buf.set([0xff, 0xd8], 4 + metaBytes.byteLength);
			return buf.buffer;
		};
		expect(decodeFrame(makeRawPacket({ url: "https://a.example", width: 0, height: 100 }))).toBeUndefined();
		expect(decodeFrame(makeRawPacket({ url: "https://a.example", width: 100, height: 0 }))).toBeUndefined();
		expect(decodeFrame(makeRawPacket({ url: "https://a.example", width: -5, height: 100 }))).toBeUndefined();
		expect(decodeFrame(makeRawPacket({ url: "https://a.example", width: 100, height: -5 }))).toBeUndefined();

		const noUrlDecoded = decodeFrame(makeRawPacket({ url: 123, width: 800, height: 600 }));
		expect(noUrlDecoded?.meta).toEqual({ url: "", width: 800, height: 600 });
	});

	test("validates viewer IDs, all LIVE_INPUT variants, CLIENT_MESSAGE variants, keyAllowed, and liveSocketPath", () => {
		expect(MAX_CLIENT_MESSAGE).toBe(64 * 1024);
		expect(ALT).toBe(1);
		expect(CTRL).toBe(2);
		expect(META).toBe(4);
		expect(SHIFT).toBe(8);
		expect(SYNTHETIC_FIELDS).toHaveLength(12);

		expect(isValidViewerId("viewer-abcdef0123456789")).toBe(true);
		expect(isValidViewerId("a".repeat(16))).toBe(true);
		expect(isValidViewerId("a".repeat(64))).toBe(true);
		expect(isValidViewerId("a".repeat(15))).toBe(false);
		expect(isValidViewerId("a".repeat(65))).toBe(false);
		expect(isValidViewerId("viewer-abcdef0123456789!")).toBe(false);
		expect(isValidViewerId("!viewer-abcdef0123456789")).toBe(false);
		expect(isValidViewerId("bad$chars-0123456789")).toBe(false);

		// Pointer boundaries & defaults
		expect(LIVE_INPUT.parse({ type: "pointer", phase: "down", x: 0, y: 20_000 })).toEqual({
			type: "pointer",
			phase: "down",
			x: 0,
			y: 20_000,
			button: "left",
			clickCount: 1,
		});
		expect(
			LIVE_INPUT.parse({ type: "pointer", phase: "move", x: 50, y: 60, button: "middle", clickCount: 2 }),
		).toBeDefined();
		expect(
			LIVE_INPUT.parse({ type: "pointer", phase: "up", x: 50, y: 60, button: "right", clickCount: 3 }),
		).toBeDefined();
		expect(LIVE_INPUT.safeParse({ type: "pointer", phase: "down", x: -1, y: 0 }).success).toBe(false);
		expect(LIVE_INPUT.safeParse({ type: "pointer", phase: "down", x: 20_001, y: 0 }).success).toBe(false);
		expect(LIVE_INPUT.safeParse({ type: "pointer", phase: "down", x: 0, y: 0, clickCount: 0 }).success).toBe(false);
		expect(LIVE_INPUT.safeParse({ type: "pointer", phase: "down", x: 0, y: 0, clickCount: 4 }).success).toBe(false);

		// Wheel boundaries
		expect(LIVE_INPUT.parse({ type: "wheel", x: 10, y: 20, deltaX: -10_000, deltaY: 10_000 })).toBeDefined();
		expect(LIVE_INPUT.safeParse({ type: "wheel", x: 10, y: 20, deltaX: -10_001, deltaY: 0 }).success).toBe(false);
		expect(LIVE_INPUT.safeParse({ type: "wheel", x: 10, y: 20, deltaX: 0, deltaY: 10_001 }).success).toBe(false);

		// Key boundaries & defaults
		expect(LIVE_INPUT.parse({ type: "key", phase: "down", key: "Enter" })).toEqual({
			type: "key",
			phase: "down",
			key: "Enter",
			code: "",
			keyCode: 0,
			modifiers: 0,
		});
		expect(
			LIVE_INPUT.parse({ type: "key", phase: "up", key: "a", code: "KeyA", keyCode: 255, modifiers: 15 }),
		).toBeDefined();
		expect(LIVE_INPUT.safeParse({ type: "key", phase: "down", key: "" }).success).toBe(false);
		expect(LIVE_INPUT.safeParse({ type: "key", phase: "down", key: "a".repeat(33) }).success).toBe(false);
		expect(LIVE_INPUT.safeParse({ type: "key", phase: "down", key: "a", code: "x".repeat(33) }).success).toBe(false);
		expect(LIVE_INPUT.safeParse({ type: "key", phase: "down", key: "a", keyCode: -1 }).success).toBe(false);
		expect(LIVE_INPUT.safeParse({ type: "key", phase: "down", key: "a", keyCode: 256 }).success).toBe(false);
		expect(LIVE_INPUT.safeParse({ type: "key", phase: "down", key: "a", modifiers: -1 }).success).toBe(false);
		expect(LIVE_INPUT.safeParse({ type: "key", phase: "down", key: "a", modifiers: 16 }).success).toBe(false);

		// Other LIVE_INPUT variants
		expect(LIVE_INPUT.parse({ type: "text", text: "hello" })).toEqual({ type: "text", text: "hello" });
		expect(LIVE_INPUT.safeParse({ type: "text", text: "" }).success).toBe(false);
		expect(LIVE_INPUT.safeParse({ type: "text", text: "x".repeat(2001) }).success).toBe(false);
		for (const field of SYNTHETIC_FIELDS) {
			expect(LIVE_INPUT.parse({ type: "fake", field })).toEqual({ type: "fake", field });
		}
		expect(LIVE_INPUT.parse({ type: "history", direction: "back" })).toEqual({ type: "history", direction: "back" });
		expect(LIVE_INPUT.parse({ type: "history", direction: "forward" })).toEqual({
			type: "history",
			direction: "forward",
		});
		expect(LIVE_INPUT.parse({ type: "reload" })).toEqual({ type: "reload" });
		expect(LIVE_INPUT.parse({ type: "tab", targetId: "tab-1" })).toEqual({ type: "tab", targetId: "tab-1" });
		expect(LIVE_INPUT.safeParse({ type: "tab", targetId: "" }).success).toBe(false);
		expect(LIVE_INPUT.safeParse({ type: "tab", targetId: "t".repeat(65) }).success).toBe(false);
		expect(LIVE_INPUT.parse({ type: "capture" })).toEqual({ type: "capture" });

		// CLIENT_MESSAGE variants
		expect(CLIENT_MESSAGE.parse({ type: "take", id: 1 })).toEqual({ type: "take", id: 1 });
		expect(CLIENT_MESSAGE.parse({ type: "release", id: 2, note: "done" })).toEqual({
			type: "release",
			id: 2,
			note: "done",
		});
		expect(CLIENT_MESSAGE.safeParse({ type: "release", id: 2, note: "n".repeat(1001) }).success).toBe(false);
		expect(CLIENT_MESSAGE.parse({ type: "message", id: 3, text: "hi" })).toEqual({
			type: "message",
			id: 3,
			text: "hi",
		});
		expect(CLIENT_MESSAGE.safeParse({ type: "message", id: 3, text: "" }).success).toBe(false);
		expect(CLIENT_MESSAGE.safeParse({ type: "message", id: 3, text: "m".repeat(2001) }).success).toBe(false);
		expect(CLIENT_MESSAGE.parse({ type: "input", inputs: [{ type: "reload" }] })).toEqual({
			type: "input",
			inputs: [{ type: "reload" }],
		});
		expect(CLIENT_MESSAGE.safeParse({ type: "input", inputs: [] }).success).toBe(false);
		expect(
			CLIENT_MESSAGE.safeParse({
				type: "input",
				inputs: Array.from({ length: 65 }, () => ({ type: "reload" })),
			}).success,
		).toBe(false);
		expect(CLIENT_MESSAGE.parse({ type: "quality", quality: "high" })).toEqual({ type: "quality", quality: "high" });
		expect(CLIENT_MESSAGE.parse({ type: "quality", quality: "low" })).toEqual({ type: "quality", quality: "low" });
		expect(CLIENT_MESSAGE.safeParse({ type: "unknown" }).success).toBe(false);
		expect(CLIENT_MESSAGE.safeParse({ type: "" }).success).toBe(false);

		// keyAllowed
		for (const key of ["a", "A", "z", "y", "x", "c"]) {
			expect(keyAllowed(key, CTRL)).toBe(true);
			expect(keyAllowed(key, META)).toBe(true);
		}
		expect(keyAllowed("w", CTRL)).toBe(false);
		expect(keyAllowed("w", META)).toBe(false);
		expect(keyAllowed("r", CTRL | SHIFT)).toBe(false);
		expect(keyAllowed("w", ALT | SHIFT)).toBe(true);
		expect(keyAllowed("Enter", 0)).toBe(true);

		expect(liveSocketPath("720575940379279361", "viewer-abcdef0123456789", "low")).toBe(
			"/api/live/720575940379279361/socket?viewer=viewer-abcdef0123456789&quality=low",
		);
		expect(liveSocketPath("720575940379279361", "viewer-abcdef0123456789")).toBe(
			"/api/live/720575940379279361/socket?viewer=viewer-abcdef0123456789&quality=high",
		);
	});
});
