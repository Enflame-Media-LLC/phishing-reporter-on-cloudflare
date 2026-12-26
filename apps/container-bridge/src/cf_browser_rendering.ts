import type { BrowserBridgeStartRequest, BrowserBridgeTaskStatus } from "@phishing/shared";
import { buildAddressBarOverlaySvg } from "./address_bar";

export type BrowserBackendName = "fabric" | "cf_browser_rendering";

export interface BrowserBackendExecutionContext {
	tmpPath: string;
	addressBarSvg: string;
	signal?: AbortSignal;
}

export interface BrowserBackend {
	readonly name: BrowserBackendName;
	execute(
		request: BrowserBridgeStartRequest,
		context: BrowserBackendExecutionContext,
	): Promise<BrowserBridgeTaskStatus>;
}

export interface CfBrowserRenderingOptions {
	accountId?: string;
	apiToken?: string;
	fetchImpl?: typeof fetch;
	viewportWidth?: number;
}

/**
 * Optional `BROWSER_BACKEND=cf_browser_rendering` adapter targeting Cloudflare Browser Rendering REST API.
 * Preserves the identical `BrowserBackend` contract as `FabricBrowserBackend`.
 */
export class CfBrowserRenderingBackend implements BrowserBackend {
	readonly name = "cf_browser_rendering" as const;
	private readonly accountId: string;
	private readonly apiToken: string;
	private readonly fetchImpl: typeof fetch;
	private readonly viewportWidth: number;

	constructor(options?: CfBrowserRenderingOptions) {
		this.accountId = options?.accountId?.trim() ?? "";
		this.apiToken = options?.apiToken?.trim() ?? "";
		this.fetchImpl = options?.fetchImpl ?? fetch;
		this.viewportWidth = options?.viewportWidth ?? 1280;
	}

	async execute(
		request: BrowserBridgeStartRequest,
		context: BrowserBackendExecutionContext,
	): Promise<BrowserBridgeTaskStatus> {
		if (!this.accountId || !this.apiToken) {
			return {
				taskId: request.taskId,
				status: "failed",
				error: "Cloudflare Browser Rendering credentials are not configured.",
			};
		}

		const endpoint = `https://api.cloudflare.com/client/v4/accounts/${encodeURIComponent(this.accountId)}/browser-rendering/snapshot`;
		const response = await this.fetchImpl(endpoint, {
			method: "POST",
			headers: {
				authorization: `Bearer ${this.apiToken}`,
				"content-type": "application/json",
			},
			body: JSON.stringify({
				url: request.targetUrl,
				viewport: { width: this.viewportWidth, height: 800 },
			}),
			signal: context.signal,
		});

		if (!response.ok) {
			return {
				taskId: request.taskId,
				status: "failed",
				error: `Cloudflare Browser Rendering request failed (${response.status})`,
			};
		}

		const data = (await response.json()) as {
			success?: boolean;
			result?: { content?: string; finalUrl?: string; title?: string };
		};
		const finalUrl = data.result?.finalUrl ?? request.targetUrl;
		const stampedAddressBarSvg = buildAddressBarOverlaySvg(finalUrl, this.viewportWidth);

		return {
			taskId: request.taskId,
			status: "completed",
			artifactKeys: [],
			summaryJson: {
				backend: this.name,
				finalUrl,
				title: data.result?.title ?? null,
				addressBarStamped: stampedAddressBarSvg.length > 0,
				egress: request.egress,
			},
		};
	}
}

export interface FabricBrowserBackendOptions {
	fabricEndpoint?: string;
	fabricApiKey?: string;
	fetchImpl?: typeof fetch;
}

/**
 * Default `BROWSER_BACKEND=fabric` adapter routing browser visits and interactive portal tasks
 * through browser-fabric with egress isolation (`phishing` / `reporting` / `residential`).
 */
export class FabricBrowserBackend implements BrowserBackend {
	readonly name = "fabric" as const;
	private readonly fabricEndpoint: string;
	private readonly fabricApiKey: string;
	private readonly fetchImpl: typeof fetch;

	constructor(options?: FabricBrowserBackendOptions) {
		this.fabricEndpoint = options?.fabricEndpoint?.trim() ?? "";
		this.fabricApiKey = options?.fabricApiKey?.trim() ?? "";
		this.fetchImpl = options?.fetchImpl ?? fetch;
	}

	async execute(
		request: BrowserBridgeStartRequest,
		context: BrowserBackendExecutionContext,
	): Promise<BrowserBridgeTaskStatus> {
		if (!this.fabricEndpoint) {
			return {
				taskId: request.taskId,
				status: "failed",
				error: "BROWSER_FABRIC_ENDPOINT is not configured for fabric backend.",
			};
		}

		const headers: Record<string, string> = { "content-type": "application/json" };
		if (this.fabricApiKey) {
			headers.authorization = `Bearer ${this.fabricApiKey}`;
		}

		const response = await this.fetchImpl(`${this.fabricEndpoint.replace(/\/$/, "")}/tasks`, {
			method: "POST",
			headers,
			body: JSON.stringify({
				taskId: request.taskId,
				kind: request.kind,
				targetUrl: request.targetUrl,
				egress: request.egress,
				egressCountry: request.egressCountry,
				instructions: request.instructions,
				evidenceR2Keys: request.evidenceR2Keys,
				addressBarOverlaySvg: context.addressBarSvg,
			}),
			signal: context.signal,
		});

		if (!response.ok) {
			return {
				taskId: request.taskId,
				status: request.kind === "portal_task" && response.status >= 500 ? "unknown_external_state" : "failed",
				error: `Fabric browser backend returned HTTP ${response.status}`,
			};
		}

		const payload = (await response.json()) as Partial<BrowserBridgeTaskStatus>;
		return {
			taskId: request.taskId,
			status: payload.status ?? "completed",
			fabricSessionId: payload.fabricSessionId,
			artifactKeys: payload.artifactKeys ?? [],
			summaryJson: {
				backend: this.name,
				...payload.summaryJson,
				addressBarStamped: true,
			},
			...(payload.error ? { error: payload.error } : {}),
		};
	}
}

export function selectBrowserBackend(
	backendName: string | undefined,
	options?: {
		cf?: CfBrowserRenderingOptions;
		fabric?: FabricBrowserBackendOptions;
	},
): BrowserBackend {
	const normalized = (backendName ?? "fabric").trim().toLowerCase();
	if (normalized === "cf_browser_rendering") {
		return new CfBrowserRenderingBackend(options?.cf);
	}
	return new FabricBrowserBackend(options?.fabric);
}
