import type { KvCache } from "../cache/kv_cache";
import { envString, type EnvRecord } from "../config/env";
import { base64UrlToBytes, bytesToBase64Url, constantTimeEqual, hmacSha256Base64Url, sha256Bytes } from "../util/hash";

export const OPERATOR_SESSION_COOKIE = "phishing_operator_session";
export const OPERATOR_SESSION_MAX_AGE_SECONDS = 30 * 24 * 60 * 60;
const DEFAULT_OPERATOR_REDIRECT = "/operator/campaigns";
const JWKS_CACHE_TTL_SECONDS = 3600;

function configuredPassword(env: EnvRecord): string | undefined {
	const password = typeof env.OPERATOR_PASSWORD === "string" ? env.OPERATOR_PASSWORD : undefined;
	return password && password.length >= 16 ? password : undefined;
}

async function sessionSecretBytes(password: string): Promise<Uint8Array> {
	// Preserves exact legacy v1 secret derivation for seamless cutover compatibility.
	return sha256Bytes(`phishing.support:operator-session:v1:${password}`);
}

async function signPayload(payload: string, password: string): Promise<string> {
	const secret = await sessionSecretBytes(password);
	return hmacSha256Base64Url(secret, payload);
}

export async function verifyOperatorPassword(candidate: string | null | undefined, env: EnvRecord): Promise<boolean> {
	const password = configuredPassword(env);
	if (!password || !candidate) return false;
	return constantTimeEqual(candidate, password);
}

export async function createOperatorSessionToken(
	env: EnvRecord,
	now: number = Date.now(),
): Promise<string | undefined> {
	const password = configuredPassword(env);
	if (!password) return undefined;
	const expiresAt = now + OPERATOR_SESSION_MAX_AGE_SECONDS * 1000;
	const nonceBytes = new Uint8Array(16);
	crypto.getRandomValues(nonceBytes);
	const nonce = bytesToBase64Url(nonceBytes);
	const payload = `${now}.${expiresAt}.${nonce}`;
	const sig = await signPayload(payload, password);
	return `${payload}.${sig}`;
}

export async function isOperatorSessionToken(
	token: string | null | undefined,
	env: EnvRecord,
	now: number = Date.now(),
): Promise<boolean> {
	const password = configuredPassword(env);
	if (!password || !token) return false;
	const parts = token.split(".");
	if (parts.length !== 4) return false;
	const [issuedStr, expiresStr, nonce, signature] = parts as [string, string, string, string];
	if (!issuedStr || !expiresStr || !nonce || !signature) return false;
	const issuedAt = Number(issuedStr);
	const expiresAt = Number(expiresStr);
	if (
		!Number.isSafeInteger(issuedAt) ||
		!Number.isSafeInteger(expiresAt) ||
		expiresAt <= now ||
		issuedAt > now + 60_000
	) {
		return false;
	}
	const expected = await signPayload(`${issuedStr}.${expiresStr}.${nonce}`, password);
	return constantTimeEqual(signature, expected);
}

export function readCookieFromHeader(cookieHeader: string | null | undefined, name: string): string | undefined {
	if (!cookieHeader) return undefined;
	for (const part of cookieHeader.split(";")) {
		const idx = part.indexOf("=");
		if (idx < 0) continue;
		const key = part.slice(0, idx).trim();
		if (key !== name) continue;
		const value = part.slice(idx + 1).trim();
		try {
			return decodeURIComponent(value);
		} catch {
			return value;
		}
	}
	return undefined;
}

export async function isOperatorCookieHeader(
	cookieHeader: string | null | undefined,
	env: EnvRecord,
	now: number = Date.now(),
): Promise<boolean> {
	const token = readCookieFromHeader(cookieHeader, OPERATOR_SESSION_COOKIE);
	return isOperatorSessionToken(token, env, now);
}

export async function isOperatorAuthorization(header: string | null | undefined, env: EnvRecord): Promise<boolean> {
	const password = configuredPassword(env);
	if (!password || !header?.startsWith("Basic ")) return false;
	let decoded: string;
	try {
		decoded = atob(header.slice("Basic ".length).trim());
	} catch {
		return false;
	}
	const sep = decoded.indexOf(":");
	if (sep < 0) return false;
	return constantTimeEqual(decoded.slice(sep + 1), password);
}

interface JwkWithKid extends JsonWebKey {
	kid?: string;
}

export interface VerifyCfAccessOptions {
	fetchImpl?: typeof fetch;
	cache?: KvCache;
	nowSec?: number;
}

/**
 * Verifies a Cloudflare Access RS256 JWT (`Cf-Access-Jwt-Assertion`) using Web Crypto
 * and caches the Zero Trust team JWKS in `KvCache` for 1 hour.
 */
export async function verifyCloudflareAccessJwt(
	jwt: string | null | undefined,
	env: EnvRecord,
	options: VerifyCfAccessOptions = {},
): Promise<boolean> {
	const teamDomain = envString(env, "CF_ACCESS_TEAM_DOMAIN")
		.replace(/^https?:\/\//i, "")
		.replace(/\/+$/, "");
	const expectedAud = envString(env, "CF_ACCESS_AUD");
	if (!jwt || !teamDomain || !expectedAud) return false;

	const parts = jwt.split(".");
	if (parts.length !== 3) return false;
	const [headerB64, payloadB64, sigB64] = parts as [string, string, string];

	let header: { alg?: string; kid?: string };
	let claims: { iss?: string; aud?: string | string[]; exp?: number; nbf?: number };
	try {
		header = JSON.parse(new TextDecoder().decode(base64UrlToBytes(headerB64))) as { alg?: string; kid?: string };
		claims = JSON.parse(new TextDecoder().decode(base64UrlToBytes(payloadB64))) as {
			iss?: string;
			aud?: string | string[];
			exp?: number;
			nbf?: number;
		};
	} catch {
		return false;
	}

	if (header.alg !== "RS256" || !header.kid) return false;
	const expectedIss = `https://${teamDomain}`;
	if (claims.iss !== expectedIss) return false;

	const audList = Array.isArray(claims.aud) ? claims.aud : typeof claims.aud === "string" ? [claims.aud] : [];
	if (!audList.includes(expectedAud)) return false;

	const nowSec = options.nowSec ?? Math.floor(Date.now() / 1000);
	if (typeof claims.exp !== "number" || claims.exp <= nowSec) return false;
	if (typeof claims.nbf === "number" && claims.nbf > nowSec + 60) return false;

	const jwksCacheKey = `cf-access:jwks:${teamDomain}`;
	let jwks = options.cache ? await options.cache.getJson<{ keys: JwkWithKid[] }>(jwksCacheKey) : null;
	if (!jwks) {
		const fetchImpl = options.fetchImpl ?? fetch;
		const res = await fetchImpl(`https://${teamDomain}/cdn-cgi/access/certs`);
		if (!res.ok) return false;
		jwks = (await res.json()) as { keys: JwkWithKid[] };
		if (options.cache && Array.isArray(jwks.keys)) {
			await options.cache.setJson(jwksCacheKey, jwks, JWKS_CACHE_TTL_SECONDS);
		}
	}

	const matchedKey = jwks.keys?.find((key) => key.kid === header.kid);
	if (!matchedKey) return false;

	try {
		const cryptoKey = await crypto.subtle.importKey(
			"jwk",
			matchedKey,
			{ name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" },
			false,
			["verify"],
		);
		const signingInput = new TextEncoder().encode(`${headerB64}.${payloadB64}`);
		const signature = base64UrlToBytes(sigB64);
		return await crypto.subtle.verify("RSASSA-PKCS1-v1_5", cryptoKey, signature, signingInput);
	} catch {
		return false;
	}
}

export async function isOperatorRequest(
	request: { headers: Pick<Headers, "get"> },
	env: EnvRecord,
	now: number = Date.now(),
	cfAccessOptions?: VerifyCfAccessOptions,
): Promise<boolean> {
	if (await isOperatorCookieHeader(request.headers.get("cookie"), env, now)) return true;
	if (await isOperatorAuthorization(request.headers.get("authorization"), env)) return true;
	const cfJwt = request.headers.get("cf-access-jwt-assertion");
	if (cfJwt && (await verifyCloudflareAccessJwt(cfJwt, env, cfAccessOptions))) return true;
	return false;
}

export function safeOperatorRedirect(next: string | null | undefined): string {
	if (!next) return DEFAULT_OPERATOR_REDIRECT;
	const trimmed = next.trim();
	if (
		!trimmed.startsWith("/operator") ||
		trimmed.startsWith("//") ||
		trimmed.includes("\r") ||
		trimmed.includes("\n")
	) {
		return DEFAULT_OPERATOR_REDIRECT;
	}
	return trimmed;
}

/**
 * Strictly host-only session cookie (`NO Domain=` attribute) so operator sessions on
 * `spamreport.enflamemedia.com` never leak to `enflamemedia.com` or sibling subdomains.
 */
export function operatorSessionCookieHeader(token: string, secure: boolean): string {
	return `${OPERATOR_SESSION_COOKIE}=${encodeURIComponent(token)}; HttpOnly; SameSite=Lax; Path=/; Max-Age=${OPERATOR_SESSION_MAX_AGE_SECONDS}${secure ? "; Secure" : ""}`;
}

export function operatorClearSessionCookieHeader(secure: boolean): string {
	return `${OPERATOR_SESSION_COOKIE}=; HttpOnly; SameSite=Lax; Path=/; Max-Age=0${secure ? "; Secure" : ""}`;
}

export function operatorChallenge(): Response {
	return Response.json(
		{ error: "Operator login required." },
		{
			status: 401,
			headers: { "Cache-Control": "no-store" },
		},
	);
}
