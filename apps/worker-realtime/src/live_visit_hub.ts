import { DurableObject } from "cloudflare:workers";
import { constantTimeEqual } from "@phishing/core/util/hash";
import type { CloudflareEnv } from "@phishing/shared";
import {
	CLIENT_MESSAGE,
	isValidViewerId,
	MAX_CLIENT_MESSAGE,
	type ScreenQuality,
	type ServerMessage,
} from "@phishing/shared/live_visit";

export const MAX_VIEWERS = 50;
export const MAX_VIEWERS_PER_IP = 5;
const MAX_VISIT_TTL_MS = 3 * 60 * 60 * 1000;

const STATE_KEY = "visit_state";

interface VisitState {
	active: boolean;
	ended: boolean;
	producerToken: string;
	driverViewerId: string | null;
}

interface ViewerAttachment {
	role: "viewer";
	viewerId: string;
	quality: ScreenQuality;
	clientIp: string;
}

interface ProducerAttachment {
	role: "producer";
}

type SocketAttachment = ViewerAttachment | ProducerAttachment;

/**
 * Interactive live-browser session hub using Cloudflare DO WebSocket Hibernation API:
 * - Enforces `MAX_VIEWERS = 50` globally AND `MAX_VIEWERS_PER_IP = 5` per client IP (`1013`).
 * - Close codes: `1008` invalid viewer, `1009` binary/oversized viewer message, `1013` cap exceeded, `1000` visit ended.
 * - Single-driver mutex (`take`/`release`) with automatic driver release on viewer disconnect.
 * - Authenticated `/producer` channel pushes quality-tagged binary JPEG frames (`0=low`, `1=high`).
 */
export class LiveVisitHub extends DurableObject<CloudflareEnv> {
	constructor(ctx: DurableObjectState, env: CloudflareEnv) {
		super(ctx, env);
		this.ctx.setWebSocketAutoResponse(new WebSocketRequestResponsePair("ping", "pong"));
	}

	private async loadState(): Promise<VisitState> {
		return (
			(await this.ctx.storage.get<VisitState>(STATE_KEY)) ?? {
				active: false,
				ended: false,
				producerToken: "",
				driverViewerId: null,
			}
		);
	}

	private async saveState(state: VisitState): Promise<void> {
		await this.ctx.storage.put(STATE_KEY, state);
	}

	private getViewerSockets(): Array<{ ws: WebSocket; meta: ViewerAttachment }> {
		const out: Array<{ ws: WebSocket; meta: ViewerAttachment }> = [];
		for (const ws of this.ctx.getWebSockets("viewer")) {
			const meta = ws.deserializeAttachment() as SocketAttachment | null;
			if (meta?.role === "viewer") {
				out.push({ ws, meta });
			}
		}
		return out;
	}

	private getProducerSockets(): WebSocket[] {
		return this.ctx.getWebSockets("producer");
	}

	private sendJson(ws: WebSocket, message: ServerMessage): void {
		try {
			ws.send(JSON.stringify(message));
		} catch {
			// closed socket ignored
		}
	}

	private broadcastControl(state: VisitState): void {
		const viewers = this.getViewerSockets();
		for (const { ws, meta } of viewers) {
			this.sendJson(ws, {
				type: "control",
				driver: state.driverViewerId,
				viewers: viewers.length,
				you: state.driverViewerId === meta.viewerId,
			});
		}
	}

	async startVisit(input: { producerToken: string }): Promise<void> {
		const state: VisitState = {
			active: true,
			ended: false,
			producerToken: input.producerToken,
			driverViewerId: null,
		};
		await this.saveState(state);
		await this.ctx.storage.setAlarm(Date.now() + MAX_VISIT_TTL_MS);
	}

	async endVisit(): Promise<void> {
		const state = await this.loadState();
		state.active = false;
		state.ended = true;
		state.driverViewerId = null;
		await this.saveState(state);

		for (const { ws } of this.getViewerSockets()) {
			this.sendJson(ws, { type: "end" });
			try {
				ws.close(1000, "visit_ended");
			} catch {
				// ignore
			}
		}
		for (const ws of this.getProducerSockets()) {
			try {
				ws.close(1000, "visit_ended");
			} catch {
				// ignore
			}
		}
	}

	async fetch(request: Request): Promise<Response> {
		const url = new URL(request.url);
		if (request.headers.get("upgrade")?.toLowerCase() !== "websocket") {
			return new Response("Upgrade Required", { status: 426 });
		}

		const state = await this.loadState();

		if (url.pathname === "/producer") {
			const auth = request.headers.get("authorization") ?? "";
			const token = auth.startsWith("Bearer ") ? auth.slice("Bearer ".length).trim() : "";
			if (!state.active || !state.producerToken || !constantTimeEqual(token, state.producerToken)) {
				return new Response("Unauthorized", { status: 401 });
			}
			const pair = new WebSocketPair();
			const [client, server] = [pair[0], pair[1]];
			this.ctx.acceptWebSocket(server, ["producer"]);
			server.serializeAttachment({ role: "producer" } satisfies ProducerAttachment);
			return new Response(null, { status: 101, webSocket: client });
		}

		if (url.pathname === "/connect") {
			const pair = new WebSocketPair();
			const [client, server] = [pair[0], pair[1]];
			const viewerId = url.searchParams.get("viewer");
			const qualityParam = url.searchParams.get("quality");
			const quality: ScreenQuality = qualityParam === "high" ? "high" : "low";
			const clientIp = (request.headers.get("x-viewer-ip") ?? "unknown").trim().slice(0, 64);

			if (!isValidViewerId(viewerId)) {
				this.ctx.acceptWebSocket(server, ["rejected"]);
				server.close(1008, "invalid_viewer");
				return new Response(null, { status: 101, webSocket: client });
			}

			if (!state.active || state.ended) {
				this.ctx.acceptWebSocket(server, ["rejected"]);
				this.sendJson(server, { type: "end" });
				server.close(1000, "visit_ended");
				return new Response(null, { status: 101, webSocket: client });
			}

			const currentViewers = this.getViewerSockets();
			const perIpCount = currentViewers.filter((v) => v.meta.clientIp === clientIp).length;
			if (currentViewers.length >= MAX_VIEWERS || perIpCount >= MAX_VIEWERS_PER_IP) {
				this.ctx.acceptWebSocket(server, ["rejected"]);
				this.sendJson(server, {
					type: "refused",
					status: 429,
					error: "Too many active viewers for this live visit.",
				});
				server.close(1013, "viewer_limit_exceeded");
				return new Response(null, { status: 101, webSocket: client });
			}

			this.ctx.acceptWebSocket(server, ["viewer"]);
			const attachment: ViewerAttachment = { role: "viewer", viewerId, quality, clientIp };
			server.serializeAttachment(attachment);
			this.broadcastControl(state);
			return new Response(null, { status: 101, webSocket: client });
		}

		return new Response("Not Found", { status: 404 });
	}

	async webSocketMessage(ws: WebSocket, message: string | ArrayBuffer): Promise<void> {
		const meta = ws.deserializeAttachment() as SocketAttachment | null;
		if (!meta) return;

		if (meta.role === "producer") {
			if (message instanceof ArrayBuffer && message.byteLength > 1) {
				const bytes = new Uint8Array(message);
				const frameQuality: ScreenQuality = bytes[0] === 1 ? "high" : "low";
				const payload = bytes.subarray(1);
				for (const viewer of this.getViewerSockets()) {
					if (viewer.meta.quality === frameQuality) {
						try {
							viewer.ws.send(payload);
						} catch {
							// drop stale viewer frame cleanly without buffering
						}
					}
				}
			}
			return;
		}

		// Viewer messages: binary messages or > 64 KiB text close immediately with 1009
		if (typeof message !== "string") {
			ws.close(1009, "binary_not_allowed");
			return;
		}
		if (new TextEncoder().encode(message).byteLength > MAX_CLIENT_MESSAGE) {
			ws.close(1009, "message_too_large");
			return;
		}

		let parsedJson: unknown;
		try {
			parsedJson = JSON.parse(message);
		} catch {
			this.sendJson(ws, { type: "refused", status: 400, error: "Invalid JSON message." });
			return;
		}

		const parsed = CLIENT_MESSAGE.safeParse(parsedJson);
		if (!parsed.success) {
			this.sendJson(ws, { type: "refused", status: 400, error: "Invalid client command." });
			return;
		}

		const cmd = parsed.data;
		const state = await this.loadState();

		switch (cmd.type) {
			case "quality": {
				const nextMeta: ViewerAttachment = { ...meta, quality: cmd.quality };
				ws.serializeAttachment(nextMeta);
				return;
			}
			case "take": {
				if (state.driverViewerId && state.driverViewerId !== meta.viewerId) {
					this.sendJson(ws, {
						type: "reply",
						id: cmd.id,
						ok: false,
						status: 409,
						error: "Another viewer currently controls this browser.",
					});
					return;
				}
				state.driverViewerId = meta.viewerId;
				await this.saveState(state);
				this.sendJson(ws, { type: "reply", id: cmd.id, ok: true });
				this.broadcastControl(state);
				return;
			}
			case "release": {
				if (state.driverViewerId !== meta.viewerId) {
					this.sendJson(ws, {
						type: "reply",
						id: cmd.id,
						ok: false,
						status: 403,
						error: "You do not currently hold driver control.",
					});
					return;
				}
				state.driverViewerId = null;
				await this.saveState(state);
				this.sendJson(ws, { type: "reply", id: cmd.id, ok: true });
				for (const prod of this.getProducerSockets()) {
					prod.send(JSON.stringify({ type: "release", viewerId: meta.viewerId, note: cmd.note }));
				}
				this.broadcastControl(state);
				return;
			}
			case "message": {
				for (const prod of this.getProducerSockets()) {
					prod.send(JSON.stringify({ type: "message", viewerId: meta.viewerId, text: cmd.text }));
				}
				this.sendJson(ws, { type: "reply", id: cmd.id, ok: true });
				return;
			}
			case "input": {
				if (state.driverViewerId !== meta.viewerId) {
					this.sendJson(ws, { type: "refused", status: 403, error: "Take control before sending input." });
					return;
				}
				for (const prod of this.getProducerSockets()) {
					prod.send(JSON.stringify({ type: "input", viewerId: meta.viewerId, inputs: cmd.inputs }));
				}
				return;
			}
		}
	}

	private async handleViewerDisconnect(ws: WebSocket): Promise<void> {
		const meta = ws.deserializeAttachment() as SocketAttachment | null;
		if (meta?.role !== "viewer") return;
		const state = await this.loadState();
		if (state.driverViewerId === meta.viewerId) {
			state.driverViewerId = null;
			await this.saveState(state);
		}
		this.broadcastControl(state);
	}

	async webSocketClose(ws: WebSocket): Promise<void> {
		await this.handleViewerDisconnect(ws);
	}

	async webSocketError(ws: WebSocket): Promise<void> {
		await this.handleViewerDisconnect(ws);
	}

	async alarm(): Promise<void> {
		await this.endVisit();
		await this.ctx.storage.deleteAll();
	}
}
