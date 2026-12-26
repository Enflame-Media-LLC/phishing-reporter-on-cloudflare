import createClient, { type Client, type ClientOptions } from "openapi-fetch";
import type { components, paths } from "./schema";

export type ApiErrorPayload = components["schemas"]["ErrorResponse"];
export type SubmissionCreatedResponse = components["schemas"]["SubmissionCreatedResponse"];

export class ApiError extends Error {
	readonly status: number;
	readonly code?: string;
	readonly details?: unknown;

	constructor(status: number, payload: ApiErrorPayload) {
		super(payload.error || `HTTP ${status}`);
		this.name = "ApiError";
		this.status = status;
		this.code = payload.code;
		this.details = payload.details;
	}
}

export async function parseApiError(response: Response): Promise<ApiError> {
	try {
		const json = (await response.json()) as Partial<ApiErrorPayload>;
		return new ApiError(response.status, {
			error: typeof json.error === "string" ? json.error : response.statusText || `HTTP ${response.status}`,
			code: typeof json.code === "string" ? json.code : undefined,
			details: json.details,
		});
	} catch {
		return new ApiError(response.status, {
			error: response.statusText || `HTTP ${response.status}`,
		});
	}
}

export type FetchLike = (input: RequestInfo | URL, init?: RequestInit) => Promise<Response>;

export interface PhishingApiClientOptions {
	baseUrl?: string;
	fetch?: FetchLike;
	headers?: HeadersInit;
}

export interface UploadEmlOptions {
	filename?: string;
	turnstileToken?: string;
	signal?: AbortSignal;
}

export interface PhishingApiClient {
	readonly api: Client<paths>;
	uploadEml(content: Blob | Uint8Array | ArrayBuffer, options?: UploadEmlOptions): Promise<SubmissionCreatedResponse>;
	downloadBlob(path: string, init?: { signal?: AbortSignal; headers?: HeadersInit }): Promise<Blob>;
}

function resolveUrl(baseUrl: string, path: string): string {
	const normalizedBase = baseUrl.replace(/\/+$/, "");
	const normalizedPath = path.startsWith("/") ? path : `/${path}`;
	return `${normalizedBase}${normalizedPath}`;
}

export function createPhishingApiClient(options: PhishingApiClientOptions = {}): PhishingApiClient {
	const baseUrl = options.baseUrl ?? "";
	const fetchImpl: FetchLike = options.fetch ?? ((input, init) => fetch(input, init));

	const wrappedFetch: FetchLike = (input, init) => {
		if (input instanceof Request) {
			const req = new Request(input, { credentials: "include" });
			return fetchImpl(req);
		}
		return fetchImpl(input, { ...init, credentials: "include" });
	};

	const clientOptions: ClientOptions = {
		baseUrl,
		fetch: wrappedFetch as ClientOptions["fetch"],
		credentials: "include",
		headers: options.headers,
	};

	const api = createClient<paths>(clientOptions);

	return {
		api,

		async uploadEml(
			content: Blob | Uint8Array | ArrayBuffer,
			uploadOptions: UploadEmlOptions = {},
		): Promise<SubmissionCreatedResponse> {
			const headers = new Headers(options.headers);
			if (uploadOptions.turnstileToken) {
				headers.set("cf-turnstile-response", uploadOptions.turnstileToken);
			}

			let body: BodyInit;
			if (uploadOptions.filename) {
				const form = new FormData();
				const blob =
					content instanceof Blob
						? content
						: new Blob([content instanceof Uint8Array ? new Uint8Array(content) : content], {
								type: "message/rfc822",
							});
				form.set("file", blob, uploadOptions.filename);
				if (uploadOptions.turnstileToken) {
					form.set("turnstileToken", uploadOptions.turnstileToken);
				}
				body = form;
			} else {
				headers.set("content-type", "message/rfc822");
				body = content instanceof Uint8Array ? new Uint8Array(content) : content;
			}

			const response = await wrappedFetch(resolveUrl(baseUrl, "/api/submissions/email"), {
				method: "POST",
				headers,
				body,
				signal: uploadOptions.signal,
			});

			if (!response.ok) {
				throw await parseApiError(response);
			}
			return (await response.json()) as SubmissionCreatedResponse;
		},

		async downloadBlob(path: string, init: { signal?: AbortSignal; headers?: HeadersInit } = {}): Promise<Blob> {
			const headers = new Headers(options.headers);
			if (init.headers) {
				new Headers(init.headers).forEach((value, key) => {
					headers.set(key, value);
				});
			}
			const response = await wrappedFetch(resolveUrl(baseUrl, path), {
				method: "GET",
				headers,
				signal: init.signal,
			});
			if (!response.ok) {
				throw await parseApiError(response);
			}
			return response.blob();
		},
	};
}
