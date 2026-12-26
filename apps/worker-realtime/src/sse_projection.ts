import { redactBackendSecrets } from "@phishing/core/domain/exfiltration";

const SENSITIVE_KEY_RE = /^(?:password|secret|token|cookie|authorization|apikey|api_key|jsessionid|xsrftoken)$/i;

export interface StreamEvent extends Record<string, unknown> {
	type: string;
	seq?: number;
	ts?: number;
}

export interface ProjectSseOptions {
	progressOnly?: boolean;
	includeBrowser?: boolean;
}

const TERMINAL_EVENT_TYPES = new Set([
	"run.completed",
	"run.failed",
	"submission.completed",
	"submission.failed",
	"analysis.completed",
	"analysis.failed",
]);

const MILESTONE_EVENT_TYPES = new Set([
	"analysis.step",
	"visit.started",
	"visit.completed",
	"verdict.ready",
	"report.created",
	...TERMINAL_EVENT_TYPES,
]);

export function isTerminalEvent(event: StreamEvent): boolean {
	return TERMINAL_EVENT_TYPES.has(event.type);
}

export function isMilestoneEvent(event: StreamEvent): boolean {
	return MILESTONE_EVENT_TYPES.has(event.type);
}

export function withoutBackendSecrets<T>(value: T): T {
	if (typeof value === "string") {
		return redactBackendSecrets(value) as T;
	}
	if (Array.isArray(value)) {
		return value.map((item) => withoutBackendSecrets(item)) as T;
	}
	if (typeof value === "object" && value !== null) {
		const out: Record<string, unknown> = {};
		for (const [key, val] of Object.entries(value as Record<string, unknown>)) {
			if (SENSITIVE_KEY_RE.test(key)) {
				out[key] = "[redacted]";
			} else if (key === "reasoning" || key === "encrypted_content") {
				// Strip internal model reasoning payloads from public streams
				continue;
			} else {
				out[key] = withoutBackendSecrets(val);
			}
		}
		return out as T;
	}
	return value;
}

export function projectSseEvent(event: StreamEvent, options: ProjectSseOptions = {}): StreamEvent | null {
	if (options.progressOnly && (event.type.endsWith(".delta") || event.type === "token")) {
		return null;
	}
	if (options.includeBrowser === false && event.type.startsWith("browser.")) {
		return null;
	}
	return withoutBackendSecrets(event);
}
