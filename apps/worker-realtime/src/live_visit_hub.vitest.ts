import { env } from "cloudflare:test";
import { decodeFrame, encodeFrame, MAX_CLIENT_MESSAGE } from "@phishing/shared/live_visit";
import { describe, expect, test } from "vitest";
import type { LiveVisitHub } from "./live_visit_hub";

interface LiveTestEnv {
	LIVE_VISIT_HUB: DurableObjectNamespace<LiveVisitHub>;
}

function collectMessages(ws: WebSocket): {
	texts: unknown[];
	binaries: ArrayBuffer[];
	closed: Promise<{ code: number; reason: string }>;
} {
	const texts: unknown[] = [];
	const binaries: ArrayBuffer[] = [];
	let resolveClosed!: (ev: { code: number; reason: string }) => void;
	const closed = new Promise<{ code: number; reason: string }>((r) => {
		resolveClosed = r;
	});
	ws.addEventListener("message", (event) => {
		if (typeof event.data === "string") {
			try {
				texts.push(JSON.parse(event.data));
			} catch {
				texts.push(event.data);
			}
		} else if (event.data instanceof ArrayBuffer) {
			binaries.push(event.data);
		}
	});
	ws.addEventListener("close", (event) => {
		resolveClosed({ code: event.code, reason: event.reason });
	});
	ws.accept();
	return { texts, binaries, closed };
}

async function waitFor(cond: () => boolean, timeoutMs = 1500): Promise<void> {
	const start = Date.now();
	while (!cond()) {
		if (Date.now() - start > timeoutMs) throw new Error("Timed out waiting for WebSocket condition");
		await new Promise((r) => setTimeout(r, 15));
	}
}

describe("Task 10 (PSH-10): LiveVisitHub Durable Object WebSocket Hibernation", () => {
	test("rejects unauthenticated producer, invalid viewer (1008), per-IP > 5 (1013), binary/oversized viewer message (1009)", async () => {
		const { LIVE_VISIT_HUB } = env as unknown as LiveTestEnv;
		const stub = LIVE_VISIT_HUB.get(LIVE_VISIT_HUB.idFromName("visit:guards-1"));

		// Register visit with secret producer token
		await stub.startVisit({ producerToken: "prod-secret-token-123456" });

		// Unauthenticated producer rejected with 401
		const badProd = await stub.fetch("https://internal/producer", {
			headers: { Upgrade: "websocket", Authorization: "Bearer wrong-token" },
		});
		expect(badProd.status).toBe(401);

		// Invalid viewer ID (< 16 chars) -> accepted then closed with 1008
		const badViewerRes = await stub.fetch("https://internal/connect?viewer=short&quality=low", {
			headers: { Upgrade: "websocket", "x-viewer-ip": "198.51.100.1" },
		});
		expect(badViewerRes.status).toBe(101);
		const badViewer = collectMessages(badViewerRes.webSocket!);
		expect((await badViewer.closed).code).toBe(1008);

		// Per-IP viewer limit (MAX_VIEWERS_PER_IP = 5): 6th socket from same IP gets 1013!
		const sameIpSockets: WebSocket[] = [];
		for (let i = 0; i < 5; i++) {
			const res = await stub.fetch(`https://internal/connect?viewer=viewer-ip-slot-0000${i}&quality=low`, {
				headers: { Upgrade: "websocket", "x-viewer-ip": "198.51.100.5" },
			});
			expect(res.status).toBe(101);
			res.webSocket!.accept();
			sameIpSockets.push(res.webSocket!);
		}

		const sixthRes = await stub.fetch("https://internal/connect?viewer=viewer-ip-slot-00009&quality=low", {
			headers: { Upgrade: "websocket", "x-viewer-ip": "198.51.100.5" },
		});
		expect(sixthRes.status).toBe(101);
		const sixth = collectMessages(sixthRes.webSocket!);
		expect((await sixth.closed).code).toBe(1013);

		// Oversized message (> 64 KiB) from viewer closes with 1009
		const oversizedRes = await stub.fetch("https://internal/connect?viewer=viewer-oversize-0001&quality=low", {
			headers: { Upgrade: "websocket", "x-viewer-ip": "198.51.100.9" },
		});
		const oversizedWs = oversizedRes.webSocket!;
		const oversized = collectMessages(oversizedWs);
		oversizedWs.send("x".repeat(MAX_CLIENT_MESSAGE + 10));
		expect((await oversized.closed).code).toBe(1009);

		for (const ws of sameIpSockets) ws.close(1000, "done");
	});

	test("enforces single-driver take/release, disconnect auto-release, quality-filtered binary frame fan-out, and clean end (1000)", async () => {
		const { LIVE_VISIT_HUB } = env as unknown as LiveTestEnv;
		const stub = LIVE_VISIT_HUB.get(LIVE_VISIT_HUB.idFromName("visit:live-flow-1"));
		await stub.startVisit({ producerToken: "prod-secret-token-abcdef" });

		// Connect authenticated producer
		const prodRes = await stub.fetch("https://internal/producer", {
			headers: { Upgrade: "websocket", Authorization: "Bearer prod-secret-token-abcdef" },
		});
		expect(prodRes.status).toBe(101);
		const prodWs = prodRes.webSocket!;
		const prod = collectMessages(prodWs);

		// Connect two viewers: A (low quality) and B (high quality)
		const resA = await stub.fetch("https://internal/connect?viewer=viewer-alpha-00000001&quality=low", {
			headers: { Upgrade: "websocket", "x-viewer-ip": "203.0.113.10" },
		});
		const wsA = resA.webSocket!;
		const viewerA = collectMessages(wsA);

		const resB = await stub.fetch("https://internal/connect?viewer=viewer-bravo-00000002&quality=high", {
			headers: { Upgrade: "websocket", "x-viewer-ip": "203.0.113.11" },
		});
		const wsB = resB.webSocket!;
		const viewerB = collectMessages(wsB);

		// Viewer A takes driver control; Viewer B's competing take is refused (409)
		wsA.send(JSON.stringify({ type: "take", id: 1 }));
		await waitFor(() =>
			viewerA.texts.some(
				(m) =>
					(m as { type?: string; id?: number; ok?: boolean }).type === "reply" &&
					(m as { id?: number }).id === 1 &&
					(m as { ok?: boolean }).ok === true,
			),
		);

		wsB.send(JSON.stringify({ type: "take", id: 2 }));
		await waitFor(() =>
			viewerB.texts.some(
				(m) =>
					(m as { type?: string; id?: number; ok?: boolean; status?: number }).type === "reply" &&
					(m as { id?: number }).id === 2 &&
					(m as { ok?: boolean }).ok === false &&
					(m as { status?: number }).status === 409,
			),
		);

		// Viewer A sends pointer input -> forwarded to producer!
		wsA.send(JSON.stringify({ type: "input", inputs: [{ type: "pointer", phase: "down", x: 50, y: 60 }] }));
		await waitFor(() => prod.texts.some((m) => (m as { type?: string }).type === "input"));

		// Producer broadcasts a "high" quality binary JPEG frame -> ONLY Viewer B receives it!
		const frameBytes = encodeFrame(
			{ url: "https://evil.example", width: 1280, height: 720 },
			new Uint8Array([0xff, 0xd8, 1, 2]),
		);
		const taggedHigh = new Uint8Array(1 + frameBytes.byteLength);
		taggedHigh[0] = 1; // 0 = low, 1 = high
		taggedHigh.set(frameBytes, 1);
		prodWs.send(taggedHigh);
		await waitFor(() => viewerB.binaries.length === 1);
		expect(viewerA.binaries.length).toBe(0);
		expect(decodeFrame(viewerB.binaries[0]!)?.meta.url).toBe("https://evil.example");

		// Viewer A disconnects -> driver lock auto-releases so Viewer B can now take control!
		wsA.close(1000, "bye");
		await waitFor(() =>
			viewerB.texts.some(
				(m) =>
					(m as { type?: string; driver?: unknown }).type === "control" && (m as { driver?: unknown }).driver === null,
			),
		);
		wsB.send(JSON.stringify({ type: "take", id: 3 }));
		await waitFor(() =>
			viewerB.texts.some(
				(m) =>
					(m as { type?: string; id?: number; ok?: boolean }).type === "reply" &&
					(m as { id?: number }).id === 3 &&
					(m as { ok?: boolean }).ok === true,
			),
		);

		// Producer ends visit -> broadcasts { type: "end" } and closes viewers with 1000
		await stub.endVisit();
		expect((await viewerB.closed).code).toBe(1000);
		expect(viewerB.texts.some((m) => (m as { type?: string }).type === "end")).toBe(true);
		prodWs.close(1000, "done");
	});
});
