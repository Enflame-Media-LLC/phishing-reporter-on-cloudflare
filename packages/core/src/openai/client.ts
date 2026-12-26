import OpenAI from "openai";
import { envString, type EnvRecord } from "../config/env";
import type { ImageProcessor } from "../images/types";

export const OPTIONAL_CALL_TIMEOUT_MS = 45_000;
export const DEFAULT_OPENAI_MODEL = "gpt-4.1-mini";

export interface ConfiguredOpenAIClient {
	client: OpenAI;
	baseURL: string;
	model: string;
	defaultHeaders: Record<string, string>;
	images?: ImageProcessor;
}

export function getOpenAIClient(env: EnvRecord, images?: ImageProcessor): ConfiguredOpenAIClient {
	const apiKey = envString(env, "OPENAI_API_KEY");
	if (!apiKey) {
		throw new Error("OPENAI_API_KEY is not configured in Cloudflare Workers environment.");
	}

	const aiGatewayBaseUrl = envString(env, "AI_GATEWAY_BASE_URL");
	const directBaseUrl = envString(env, "OPENAI_API_BASE_URL", "https://api.openai.com/v1");
	const baseURL = aiGatewayBaseUrl || directBaseUrl;
	const model = envString(env, "OPENAI_MODEL", DEFAULT_OPENAI_MODEL);

	const defaultHeaders: Record<string, string> = {};
	const cfAigToken = envString(env, "CF_AIG_TOKEN");
	if (aiGatewayBaseUrl && cfAigToken) {
		defaultHeaders["cf-aig-authorization"] = cfAigToken.startsWith("Bearer ") ? cfAigToken : `Bearer ${cfAigToken}`;
	}

	const client = new OpenAI({
		apiKey,
		baseURL,
		defaultHeaders,
		timeout: OPTIONAL_CALL_TIMEOUT_MS,
		maxRetries: 2,
	});

	return { client, baseURL, model, defaultHeaders, images };
}

export function optionalOpenAIClient(env: EnvRecord, images?: ImageProcessor): ConfiguredOpenAIClient | undefined {
	const apiKey = envString(env, "OPENAI_API_KEY");
	if (!apiKey) return undefined;
	return getOpenAIClient(env, images);
}

/** Parses `Retry-After` from a 429 LLM response into bounded milliseconds. */
export function llmRateLimitRetryAfterMs(error: unknown, defaultMs = 30_000): number | undefined {
	if (typeof error !== "object" || error === null) return undefined;
	const err = error as { status?: unknown; headers?: Headers | Record<string, string | undefined> };
	if (err.status !== 429) return undefined;

	let rawHeader: string | null | undefined;
	if (err.headers instanceof Headers) {
		rawHeader = err.headers.get("retry-after");
	} else if (err.headers && typeof err.headers === "object") {
		rawHeader = err.headers["retry-after"] ?? err.headers["Retry-After"];
	}
	if (!rawHeader) return defaultMs;

	const seconds = Number(rawHeader);
	if (Number.isFinite(seconds) && seconds > 0) {
		return Math.min(300_000, Math.ceil(seconds * 1000));
	}
	const dateMs = Date.parse(rawHeader);
	if (Number.isFinite(dateMs)) {
		return Math.max(1000, Math.min(300_000, dateMs - Date.now()));
	}
	return defaultMs;
}
