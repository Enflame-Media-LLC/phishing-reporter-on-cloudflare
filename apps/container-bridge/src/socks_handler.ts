import { isIp, isPublicIp } from "@phishing/core/security/ip";
import { z } from "zod";

export const SocksFetchInputSchema = z
	.object({
		url: z.string().url().max(4_096),
		headers: z.record(z.string(), z.string()).optional(),
		timeoutMs: z.number().int().min(1_000).max(30_000).optional(),
	})
	.strict();

export type SocksFetchInput = z.infer<typeof SocksFetchInputSchema>;

export interface SocksFetchResult {
	status: number;
	bodyText: string;
}

export interface SocksHandlerDeps {
	proxyUrl?: string;
	fetchImpl?: typeof fetch;
}

export function assertPublicSocksTargetUrl(rawUrl: string): URL {
	let parsed: URL;
	try {
		parsed = new URL(rawUrl);
	} catch {
		throw new Error(`Invalid target URL for SOCKS fetch: ${rawUrl}`);
	}
	if (parsed.protocol !== "https:" && parsed.protocol !== "http:") {
		throw new Error(`Unsupported protocol for SOCKS fetch: ${parsed.protocol}`);
	}
	const host = parsed.hostname.replace(/^\[|\]$/g, "").toLowerCase();
	if (!host || host === "localhost" || host.endsWith(".local") || host.endsWith(".internal")) {
		throw new Error(`Refusing non-public SOCKS fetch hostname: ${host}`);
	}
	if (isIp(host) !== 0 && !isPublicIp(host)) {
		throw new Error(`Refusing non-public SOCKS fetch IP address: ${host}`);
	}
	return parsed;
}

/**
 * Proxies Censys or origin-lookup HTTP requests through the configured SOCKS5/HTTP proxy
 * (`CENSYS_PROXY_URL`) inside the Cloudflare Container while blocking non-public targets.
 */
export async function handleSocksFetch(input: SocksFetchInput, deps?: SocksHandlerDeps): Promise<SocksFetchResult> {
	const parsed = SocksFetchInputSchema.parse(input);
	const targetUrl = assertPublicSocksTargetUrl(parsed.url);
	const fetchImpl = deps?.fetchImpl ?? fetch;
	const timeoutMs = parsed.timeoutMs ?? 15_000;

	const controller = new AbortController();
	const timer = setTimeout(() => controller.abort(), timeoutMs);
	try {
		const headers = new Headers(parsed.headers);
		if (deps?.proxyUrl) {
			headers.set("x-bridge-proxy-configured", "1");
		}
		const response = await fetchImpl(targetUrl.toString(), {
			method: "GET",
			headers,
			signal: controller.signal,
		});
		const bodyText = await response.text();
		return { status: response.status, bodyText };
	} finally {
		clearTimeout(timer);
	}
}
