import { constantTimeEqual, hmacSha256Base64Url } from "@phishing/core";
import {
	type BrowserBridgeClient,
	type BrowserBridgeStartRequest,
	type BrowserBridgeTaskStatus,
	type CloudflareEnv,
	type OriginProbeClient,
	type OriginProbeSliceRequest,
	type OriginProbeSliceResult,
	WORKFLOW_NAMES,
	type WorkflowBinding,
	type WorkflowName,
} from "@phishing/shared";

export const MAX_WORKFLOW_STEP_STATE_BYTES = 64 * 1024; // 64 KiB strict compact JSON cap

export interface SerializableTaskSummary {
	taskId: string;
	status: BrowserBridgeTaskStatus["status"];
	artifactKeys: string[];
	summaryJsonStr: string;
	error: string | null;
}

export function toSerializableTaskSummary(raw: {
	taskId: string;
	status?: BrowserBridgeTaskStatus["status"];
	artifactKeys?: readonly string[];
	summaryJson?: Record<string, unknown>;
	summaryJsonStr?: string;
	error?: string | null;
}): SerializableTaskSummary {
	return {
		taskId: raw.taskId,
		status: raw.status ?? "failed",
		artifactKeys: Array.isArray(raw.artifactKeys) ? [...raw.artifactKeys] : [],
		summaryJsonStr: raw.summaryJsonStr ?? (raw.summaryJson ? JSON.stringify(raw.summaryJson) : "{}"),
		error: typeof raw.error === "string" ? raw.error : null,
	};
}

export interface WorkflowCallbackTarget {
	workflowName: WorkflowName;
	instanceId: string;
	eventType: string;
}

export async function signWorkflowCallbackToken(secret: string, target: WorkflowCallbackTarget): Promise<string> {
	return hmacSha256Base64Url(secret, `wf:${target.workflowName}:${target.instanceId}:${target.eventType}`);
}

export async function verifyWorkflowCallbackToken(
	secret: string,
	target: WorkflowCallbackTarget,
	candidate: string,
): Promise<boolean> {
	if (!secret || !candidate) return false;
	const expected = await signWorkflowCallbackToken(secret, target);
	return constantTimeEqual(expected, candidate);
}

/** Ensures Workflow step state stays compact JSON (< 64 KiB) with zero raw binary buffers. */
export function assertCompactStepState<T>(label: string, value: T): T {
	if (value instanceof Uint8Array || value instanceof ArrayBuffer) {
		throw new Error(`Workflow step "${label}" must not serialize binary buffers in step state.`);
	}
	const encoded = new TextEncoder().encode(JSON.stringify(value ?? null));
	if (encoded.byteLength >= MAX_WORKFLOW_STEP_STATE_BYTES) {
		throw new Error(`Workflow step "${label}" exceeded 64 KiB state cap (${encoded.byteLength} bytes).`);
	}
	return value;
}

export function redactSecretPlaceholders(raw: string): string {
	return raw.replace(/\{\{secret:[^}]+\}\}/gi, "[REDACTED_SECRET]");
}

function getWorkflowBinding(env: CloudflareEnv, name: WorkflowName): WorkflowBinding | undefined {
	return env[name];
}

/**
 * Authenticated internal HTTP callback (`POST /internal/workflow-event/:workflow/:instanceId`)
 * called by `apps/container-bridge` upon async task completion to wake `step.waitForEvent()`.
 */
export async function handleWorkflowCallbackRequest(request: Request, env: CloudflareEnv): Promise<Response> {
	if (request.method !== "POST") {
		return Response.json({ error: "Method not allowed." }, { status: 405 });
	}
	const url = new URL(request.url);
	const match = url.pathname.match(/^\/internal\/workflow-event\/([^/]+)\/([^/]+)$/);
	if (!match) {
		return Response.json({ error: "Not found." }, { status: 404 });
	}

	const workflowName = decodeURIComponent(match[1]!) as WorkflowName;
	const instanceId = decodeURIComponent(match[2]!);
	if (!WORKFLOW_NAMES.includes(workflowName) || !instanceId) {
		return Response.json({ error: "Unknown workflow target." }, { status: 400 });
	}

	const secret = env.INTERNAL_CALLBACK_SECRET?.trim();
	if (!secret) {
		return Response.json({ error: "Callback authentication not configured." }, { status: 503 });
	}

	const bodyText = await request.text();
	if (new TextEncoder().encode(bodyText).byteLength >= MAX_WORKFLOW_STEP_STATE_BYTES) {
		return Response.json({ error: "Callback payload exceeds 64 KiB." }, { status: 413 });
	}

	let parsed: { type?: string; payload?: unknown };
	try {
		parsed = JSON.parse(bodyText) as { type?: string; payload?: unknown };
	} catch {
		return Response.json({ error: "Invalid JSON body." }, { status: 400 });
	}

	const eventType = typeof parsed.type === "string" ? parsed.type.trim() : "";
	if (!eventType) {
		return Response.json({ error: "Missing event type." }, { status: 400 });
	}

	const token = request.headers.get("x-callback-token")?.trim() ?? "";
	const valid = await verifyWorkflowCallbackToken(secret, { workflowName, instanceId, eventType }, token);
	if (!valid) {
		return Response.json({ error: "Unauthorized callback token." }, { status: 401 });
	}

	const binding = getWorkflowBinding(env, workflowName);
	if (!binding) {
		return Response.json({ error: "Workflow binding unavailable." }, { status: 503 });
	}

	const instance = await binding.get(instanceId);
	await instance.sendEvent({ type: eventType, payload: parsed.payload ?? {} });
	return Response.json({ ok: true, workflowName, instanceId, eventType }, { status: 202 });
}

export function createContainerBridgeClients(env: CloudflareEnv): {
	browserBridge: BrowserBridgeClient;
	originProbe: OriginProbeClient;
} {
	const getStub = () => {
		if (!env.BRIDGE_CONTAINER) {
			throw new Error("BRIDGE_CONTAINER binding is not configured.");
		}
		return env.BRIDGE_CONTAINER.get(env.BRIDGE_CONTAINER.idFromName("bridge:default"));
	};

	const authHeaders = (): HeadersInit => ({
		"content-type": "application/json",
		...(env.INTERNAL_CALLBACK_SECRET ? { "x-bridge-secret": env.INTERNAL_CALLBACK_SECRET } : {}),
	});

	const browserBridge: BrowserBridgeClient = {
		async startTask(request: BrowserBridgeStartRequest) {
			const endpoint = request.kind === "visit" ? "/browser/visit" : "/browser/task";
			const res = await getStub().fetch(`https://container-bridge${endpoint}`, {
				method: "POST",
				headers: authHeaders(),
				body: JSON.stringify(request),
			});
			if (!res.ok) throw new Error(`Container bridge startTask failed (${res.status})`);
			return (await res.json()) as { taskId: string; accepted: true };
		},
		async getTaskStatus(taskId: string) {
			const res = await getStub().fetch(`https://container-bridge/tasks/${encodeURIComponent(taskId)}`, {
				method: "GET",
				headers: authHeaders(),
			});
			if (!res.ok) throw new Error(`Container bridge getTaskStatus failed (${res.status})`);
			return (await res.json()) as BrowserBridgeTaskStatus;
		},
		async cancelTask(taskId: string) {
			await getStub().fetch(`https://container-bridge/tasks/${encodeURIComponent(taskId)}`, {
				method: "DELETE",
				headers: authHeaders(),
			});
		},
	};

	const originProbe: OriginProbeClient = {
		async startSlice(request: OriginProbeSliceRequest) {
			const res = await getStub().fetch("https://container-bridge/probe/origin-tls-slice", {
				method: "POST",
				headers: authHeaders(),
				body: JSON.stringify(request),
			});
			if (!res.ok) throw new Error(`Origin probe startSlice failed (${res.status})`);
			return (await res.json()) as { taskId: string; accepted: true };
		},
		async getSliceStatus(taskId: string) {
			const res = await getStub().fetch(`https://container-bridge/tasks/${encodeURIComponent(taskId)}`, {
				method: "GET",
				headers: authHeaders(),
			});
			if (!res.ok) throw new Error(`Origin probe getSliceStatus failed (${res.status})`);
			return (await res.json()) as OriginProbeSliceResult;
		},
		async socksFetchJson(input) {
			const res = await getStub().fetch("https://container-bridge/probe/socks-fetch", {
				method: "POST",
				headers: authHeaders(),
				body: JSON.stringify(input),
			});
			if (!res.ok) throw new Error(`SOCKS fetch failed (${res.status})`);
			return (await res.json()) as { status: number; bodyText: string };
		},
	};

	return { browserBridge, originProbe };
}
