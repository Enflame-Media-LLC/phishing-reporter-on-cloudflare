import { DurableObject } from "cloudflare:workers";
import type { CloudflareEnv } from "@phishing/shared";
import {
	isMilestoneEvent,
	isTerminalEvent,
	type ProjectSseOptions,
	projectSseEvent,
	type StreamEvent,
	withoutBackendSecrets,
} from "./sse_projection";

export const MAX_EVENT_HISTORY = 500;
export const MAX_PERSISTED_MILESTONES = 25;
export const MAX_SSE_VIEWERS = 50;
export const FINISHED_TOPIC_TTL_MS = 10 * 60 * 1000;
export const IDLE_TOPIC_TTL_MS = 2 * 60 * 60 * 1000;
const KEEP_ALIVE_INTERVAL_MS = 15_000;
const MILESTONES_KEY = "milestones";
const TERMINAL_KEY = "terminal";

interface SseSubscriber {
	options: ProjectSseOptions;
	send(chunk: string): void;
	close(): void;
}

/**
 * Cost-optimized realtime event hub per run (`run:<id>`):
 * - 500-event ring buffer stays strictly in DO memory (0 DO storage writes on streaming token chunks).
 * - Only compact milestones (<= 25) persist to DO storage for post-eviction recovery.
 * - Enforces `MAX_SSE_VIEWERS = 50`, auto-closes streams on terminal events, and cleans up via DO Alarm.
 */
export class RunStreamHub extends DurableObject<CloudflareEnv> {
	private ringBuffer: StreamEvent[] = [];
	private seq = 0;
	private finished = false;
	private readonly subscribers = new Set<SseSubscriber>();
	private hydratedFromStorage = false;

	constructor(ctx: DurableObjectState, env: CloudflareEnv) {
		super(ctx, env);
		this.ctx.setWebSocketAutoResponse(new WebSocketRequestResponsePair("ping", "pong"));
	}

	private async ensureHydrated(): Promise<void> {
		if (this.hydratedFromStorage) return;
		this.hydratedFromStorage = true;
		const [milestones, terminal] = await Promise.all([
			this.ctx.storage.get<StreamEvent[]>(MILESTONES_KEY),
			this.ctx.storage.get<boolean>(TERMINAL_KEY),
		]);
		if (milestones && milestones.length > 0 && this.ringBuffer.length === 0) {
			this.ringBuffer = milestones.slice(-MAX_EVENT_HISTORY);
			this.seq = this.ringBuffer[this.ringBuffer.length - 1]?.seq ?? milestones.length;
		}
		if (terminal) {
			this.finished = true;
		}
	}

	async publish(rawEvent: StreamEvent): Promise<{ seq: number; terminal: boolean }> {
		await this.ensureHydrated();
		const redacted = withoutBackendSecrets({
			...rawEvent,
			seq: ++this.seq,
			ts: rawEvent.ts ?? Date.now(),
		});

		this.ringBuffer.push(redacted);
		if (this.ringBuffer.length > MAX_EVENT_HISTORY) {
			this.ringBuffer.splice(0, this.ringBuffer.length - MAX_EVENT_HISTORY);
		}

		const terminal = isTerminalEvent(redacted);
		if (terminal) {
			this.finished = true;
		}

		// Persist ONLY compact milestones (never individual token chunks!)
		if (isMilestoneEvent(redacted)) {
			const existing = (await this.ctx.storage.get<StreamEvent[]>(MILESTONES_KEY)) ?? [];
			const next = [...existing, redacted].slice(-MAX_PERSISTED_MILESTONES);
			await this.ctx.storage.put(MILESTONES_KEY, next);
			if (terminal) {
				await this.ctx.storage.put(TERMINAL_KEY, true);
			}
			await this.ctx.storage.setAlarm(Date.now() + (terminal ? FINISHED_TOPIC_TTL_MS : IDLE_TOPIC_TTL_MS));
		}

		// Fan out to live SSE subscribers
		for (const sub of this.subscribers) {
			const projected = projectSseEvent(redacted, sub.options);
			if (projected) {
				sub.send(`data: ${JSON.stringify(projected)}\n\n`);
			}
			if (terminal) {
				sub.close();
			}
		}

		// Fan out to hibernatable WebSocket subscribers
		for (const ws of this.ctx.getWebSockets()) {
			const attachment = (ws.deserializeAttachment() as ProjectSseOptions | null) ?? {};
			const projected = projectSseEvent(redacted, attachment);
			if (projected) {
				try {
					ws.send(JSON.stringify(projected));
				} catch {
					ws.close(1011, "send_failed");
				}
			}
			if (terminal) {
				try {
					ws.close(1000, "run_finished");
				} catch {
					// already closed
				}
			}
		}

		return { seq: this.seq, terminal };
	}

	async fetch(request: Request): Promise<Response> {
		await this.ensureHydrated();
		const url = new URL(request.url);
		const options: ProjectSseOptions = {
			progressOnly: url.searchParams.get("progress") === "1",
			includeBrowser: url.searchParams.get("browser") !== "0",
		};

		if (url.pathname === "/ws" && request.headers.get("upgrade")?.toLowerCase() === "websocket") {
			if (this.ctx.getWebSockets().length + this.subscribers.size >= MAX_SSE_VIEWERS) {
				return new Response("Too many active viewers", { status: 503 });
			}
			const pair = new WebSocketPair();
			const [client, server] = [pair[0], pair[1]];
			this.ctx.acceptWebSocket(server);
			server.serializeAttachment(options);
			server.send(JSON.stringify({ type: "connected" }));
			for (const ev of this.ringBuffer) {
				const projected = projectSseEvent(ev, options);
				if (projected) server.send(JSON.stringify(projected));
			}
			if (this.finished) {
				server.close(1000, "run_finished");
			}
			return new Response(null, { status: 101, webSocket: client });
		}

		if (url.pathname === "/stream") {
			if (this.subscribers.size + this.ctx.getWebSockets().length >= MAX_SSE_VIEWERS) {
				return new Response("Too many active SSE viewers", { status: 503 });
			}
			const encoder = new TextEncoder();
			let subscriber: SseSubscriber | undefined;
			let keepAliveTimer: ReturnType<typeof setInterval> | undefined;

			const stream = new ReadableStream<Uint8Array>({
				start: (controller) => {
					const cleanup = () => {
						if (keepAliveTimer !== undefined) {
							clearInterval(keepAliveTimer);
							keepAliveTimer = undefined;
						}
						if (subscriber) {
							this.subscribers.delete(subscriber);
							subscriber = undefined;
						}
					};

					const safeEnqueue = (text: string) => {
						try {
							controller.enqueue(encoder.encode(text));
						} catch {
							cleanup();
						}
					};

					const safeClose = () => {
						cleanup();
						try {
							controller.close();
						} catch {
							// already closed
						}
					};

					safeEnqueue('data: {"type":"connected"}\n\n');
					for (const ev of this.ringBuffer) {
						const projected = projectSseEvent(ev, options);
						if (projected) {
							safeEnqueue(`data: ${JSON.stringify(projected)}\n\n`);
						}
					}

					if (this.finished) {
						safeClose();
						return;
					}

					subscriber = {
						options,
						send: safeEnqueue,
						close: safeClose,
					};
					this.subscribers.add(subscriber);
					keepAliveTimer = setInterval(() => {
						safeEnqueue(": keep-alive\n\n");
					}, KEEP_ALIVE_INTERVAL_MS);

					request.signal.addEventListener("abort", safeClose, { once: true });
				},
				cancel: () => {
					if (keepAliveTimer !== undefined) {
						clearInterval(keepAliveTimer);
						keepAliveTimer = undefined;
					}
					if (subscriber) {
						this.subscribers.delete(subscriber);
						subscriber = undefined;
					}
				},
			});

			return new Response(stream, {
				status: 200,
				headers: {
					"Content-Type": "text/event-stream; charset=utf-8",
					"Cache-Control": "no-cache, no-transform",
				},
			});
		}

		return new Response("Not Found", { status: 404 });
	}

	async webSocketMessage(_ws: WebSocket, _message: string | ArrayBuffer): Promise<void> {
		// View-only stream; ping/pong handled automatically by WebSocketAutoResponse.
	}

	async webSocketClose(ws: WebSocket): Promise<void> {
		try {
			ws.close(1000, "closed");
		} catch {
			// ignore
		}
	}

	async alarm(): Promise<void> {
		for (const sub of this.subscribers) {
			sub.close();
		}
		for (const ws of this.ctx.getWebSockets()) {
			try {
				ws.close(1000, "expired");
			} catch {
				// ignore
			}
		}
		this.ringBuffer = [];
		this.finished = false;
		await this.ctx.storage.deleteAll();
	}
}
