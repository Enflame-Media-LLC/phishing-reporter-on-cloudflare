import { randomUUID } from "node:crypto";
import { rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { isIp, isPublicIp } from "@phishing/core/security/ip";
import {
	type BrowserBridgeStartRequest,
	BrowserBridgeStartRequestSchema,
	type BrowserBridgeTaskStatus,
	OriginProbeSliceRequestSchema,
	type OriginProbeSliceResult,
	type WorkflowCallback,
} from "@phishing/shared";
import { buildAddressBarOverlaySvg } from "./address_bar";
import { type BrowserBackend, type BrowserBackendExecutionContext, selectBrowserBackend } from "./cf_browser_rendering";
import { executeOriginProbeSlice, type OriginProbeDeps } from "./origin_probe_handler";

export type BridgeTaskRecord = BrowserBridgeTaskStatus | OriginProbeSliceResult;

export class TaskRegistry {
	private readonly records = new Map<string, BridgeTaskRecord>();
	private readonly controllers = new Map<string, AbortController>();

	get(taskId: string): BridgeTaskRecord | undefined {
		return this.records.get(taskId);
	}

	set(taskId: string, record: BridgeTaskRecord): void {
		this.records.set(taskId, record);
	}

	registerController(taskId: string, controller: AbortController): void {
		this.controllers.set(taskId, controller);
	}

	clearController(taskId: string): void {
		this.controllers.delete(taskId);
	}

	cancel(taskId: string): boolean {
		const controller = this.controllers.get(taskId);
		if (controller) {
			controller.abort();
			this.controllers.delete(taskId);
		}
		const existing = this.records.get(taskId);
		if (!existing) return false;
		if (existing.status === "queued" || existing.status === "running") {
			this.records.set(taskId, {
				...existing,
				status: "failed",
				error: "Task cancelled by caller.",
			} as BridgeTaskRecord);
		}
		return true;
	}
}

export interface BrowserHandlerDeps {
	registry: TaskRegistry;
	callbackBaseUrl: string;
	fetchImpl?: typeof fetch;
	browserBackend?: BrowserBackend;
	browserBackendName?: string;
	runBrowserTask?: (
		request: BrowserBridgeStartRequest,
		context: BrowserBackendExecutionContext,
	) => Promise<BrowserBridgeTaskStatus>;
	originProbeDeps?: OriginProbeDeps;
	onTempFileCreated?: (path: string) => void;
}

function assertPublicTargetUrl(rawUrl: string): void {
	const parsed = new URL(rawUrl);
	if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
		throw new Error(`Refusing unsupported target protocol: ${parsed.protocol}`);
	}
	const host = parsed.hostname.replace(/^\[|\]$/g, "").toLowerCase();
	if (host === "localhost" || host.endsWith(".local") || host.endsWith(".internal")) {
		throw new Error(`Refusing non-public browser target hostname: ${host}`);
	}
	if (isIp(host) !== 0 && !isPublicIp(host)) {
		throw new Error(`Refusing non-public browser target IP: ${host}`);
	}
}

async function emitWorkflowCallback(
	callbackBaseUrl: string,
	callback: WorkflowCallback,
	payload: unknown,
	fetchImpl: typeof fetch,
): Promise<void> {
	const base = callbackBaseUrl.replace(/\/$/, "");
	const endpoint = `${base}/internal/workflow-event/${encodeURIComponent(callback.workflowName)}/${encodeURIComponent(callback.instanceId)}`;
	await fetchImpl(endpoint, {
		method: "POST",
		headers: {
			"content-type": "application/json",
			"x-callback-token": callback.token,
		},
		body: JSON.stringify({
			type: callback.eventType,
			payload,
		}),
	});
}

function createTempStagePath(taskId: string): string {
	const safeTaskId = taskId.replace(/[^a-zA-Z0-9_-]/g, "_").slice(0, 48);
	return join(tmpdir(), `psh-bridge-${safeTaskId}-${randomUUID()}.json`);
}

function unlinkTempFileQuietly(tmpPath: string): void {
	try {
		rmSync(tmpPath, { force: true });
	} catch {
		// Best-effort cleanup; ignore missing file race.
	}
}

/**
 * Validates and accepts a browser visit / portal task immediately with `{ taskId, accepted: true }` (`202 Accepted`),
 * executes asynchronously with ephemeral `/tmp` staging (always unlinked in `finally`), stamps capture-time address-bar
 * SVG metadata, persists task status for `GET /tasks/:taskId`, and emits an HMAC-authenticated callback to `worker-jobs`.
 */
export function dispatchBrowserTask(rawRequest: unknown, deps: BrowserHandlerDeps): { taskId: string; accepted: true } {
	const parsed = BrowserBridgeStartRequestSchema.parse(rawRequest);
	assertPublicTargetUrl(parsed.targetUrl);

	const fetchImpl = deps.fetchImpl ?? fetch;
	const backend = deps.browserBackend ?? selectBrowserBackend(deps.browserBackendName);
	const controller = new AbortController();

	deps.registry.set(parsed.taskId, {
		taskId: parsed.taskId,
		status: "queued",
	});
	deps.registry.registerController(parsed.taskId, controller);

	const executeAsync = async (): Promise<void> => {
		const tmpPath = createTempStagePath(parsed.taskId);
		const addressBarSvg = buildAddressBarOverlaySvg(parsed.targetUrl, 1280);
		let finalStatus: BrowserBridgeTaskStatus;

		deps.registry.set(parsed.taskId, {
			taskId: parsed.taskId,
			status: "running",
		});

		try {
			// Ephemeral /tmp staging file for upload/capture evidence; guaranteed unlink in finally.
			writeFileSync(
				tmpPath,
				JSON.stringify({
					taskId: parsed.taskId,
					targetUrl: parsed.targetUrl,
					evidenceR2Keys: parsed.evidenceR2Keys ?? [],
					addressBarSvgLength: addressBarSvg.length,
				}),
				{ encoding: "utf8", mode: 0o600 },
			);
			deps.onTempFileCreated?.(tmpPath);

			const runner = deps.runBrowserTask ?? ((req, ctx) => backend.execute(req, ctx));
			finalStatus = await runner(parsed, {
				tmpPath,
				addressBarSvg,
				signal: controller.signal,
			});
		} catch (error) {
			const message = error instanceof Error ? error.message : String(error);
			finalStatus = {
				taskId: parsed.taskId,
				status: parsed.kind === "portal_task" ? "unknown_external_state" : "failed",
				error: message.slice(0, 4_000),
			};
		} finally {
			unlinkTempFileQuietly(tmpPath);
			deps.registry.clearController(parsed.taskId);
		}

		deps.registry.set(parsed.taskId, finalStatus);

		try {
			await emitWorkflowCallback(deps.callbackBaseUrl, parsed.callback, finalStatus, fetchImpl);
		} catch {
			// Workflow falls back to GET /tasks/:taskId if callback delivery fails transiently.
		}
	};

	queueMicrotask(() => {
		void executeAsync();
	});

	return { taskId: parsed.taskId, accepted: true };
}

/**
 * Accepts an origin TLS/kit-hash CIDR slice probe immediately (`202 Accepted`), validates public IPv4 targets
 * synchronously before enqueueing, executes asynchronously, stores status in `TaskRegistry`, and emits HMAC callback.
 */
export function dispatchOriginProbeSlice(
	rawRequest: unknown,
	deps: BrowserHandlerDeps,
): { taskId: string; accepted: true } {
	const parsed = OriginProbeSliceRequestSchema.parse(rawRequest);
	const fetchImpl = deps.fetchImpl ?? fetch;

	deps.registry.set(parsed.taskId, {
		taskId: parsed.taskId,
		status: "queued",
		probedCount: 0,
		matches: [],
	});

	const executeAsync = async (): Promise<void> => {
		deps.registry.set(parsed.taskId, {
			taskId: parsed.taskId,
			status: "running",
			probedCount: 0,
			matches: [],
		});

		let finalResult: OriginProbeSliceResult;
		try {
			finalResult = await executeOriginProbeSlice(parsed, deps.originProbeDeps);
		} catch (error) {
			finalResult = {
				taskId: parsed.taskId,
				status: "failed",
				probedCount: 0,
				matches: [],
				error: (error instanceof Error ? error.message : String(error)).slice(0, 4_000),
			};
		}

		deps.registry.set(parsed.taskId, finalResult);

		try {
			await emitWorkflowCallback(deps.callbackBaseUrl, parsed.callback, finalResult, fetchImpl);
		} catch {
			// OriginSweepWorkflow falls back to GET /tasks/:taskId on timeout.
		}
	};

	queueMicrotask(() => {
		void executeAsync();
	});

	return { taskId: parsed.taskId, accepted: true };
}
