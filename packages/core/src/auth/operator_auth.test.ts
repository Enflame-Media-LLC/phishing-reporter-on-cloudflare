import { describe, expect, test } from "vitest";
import { MemoryKvCache } from "../cache/kv_cache";
import {
	createOperatorSessionToken,
	isOperatorRequest,
	isOperatorSessionToken,
	OPERATOR_SESSION_COOKIE,
	operatorClearSessionCookieHeader,
	operatorSessionCookieHeader,
	safeOperatorRedirect,
	verifyCloudflareAccessJwt,
	verifyOperatorPassword,
} from "./operator_auth";

function toBase64Url(input: Uint8Array | string): string {
	const bytes = typeof input === "string" ? new TextEncoder().encode(input) : input;
	let binary = "";
	for (const b of bytes) binary += String.fromCharCode(b);
	return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
}

describe("Web Crypto Operator Auth & Host-Only Cookies (packages/core/src/auth)", () => {
	const strongPassword = "super-secret-operator-password-2026";
	const env = { OPERATOR_PASSWORD: strongPassword };

	test("verifies operator password, rejects <16-char password, signs & verifies v1 session tokens, rejects tamper & expiry", async () => {
		expect(await verifyOperatorPassword(strongPassword, env)).toBe(true);
		expect(await verifyOperatorPassword("wrong-password", env)).toBe(false);
		expect(await verifyOperatorPassword("shortpass", { OPERATOR_PASSWORD: "shortpass" })).toBe(false);

		const now = Date.UTC(2026, 11, 25, 20, 0, 0);
		const token = await createOperatorSessionToken(env, now);
		expect(token).toBeDefined();
		expect(await isOperatorSessionToken(token, env, now + 1000)).toBe(true);

		// Tampered signature fails
		const tampered = `${token!.slice(0, -2)}AA`;
		expect(await isOperatorSessionToken(tampered, env, now + 1000)).toBe(false);

		// Expired token fails (31 days later)
		expect(await isOperatorSessionToken(token, env, now + 31 * 86_400_000)).toBe(false);

		// Cookie and Basic Auth request checks
		const cookieReq = new Request("https://spamreport.enflamemedia.com/operator/campaigns", {
			headers: { Cookie: `${OPERATOR_SESSION_COOKIE}=${encodeURIComponent(token!)}` },
		});
		expect(await isOperatorRequest(cookieReq, env, now + 1000)).toBe(true);

		const basicReq = new Request("https://spamreport.enflamemedia.com/api/operator/campaigns", {
			headers: { Authorization: `Basic ${btoa(`operator:${strongPassword}`)}` },
		});
		expect(await isOperatorRequest(basicReq, env, now + 1000)).toBe(true);
	});

	test("issues strictly host-only cookies (NO Domain= attribute) and blocks open redirects", () => {
		const header = operatorSessionCookieHeader("tok123", true);
		expect(header).toContain(`${OPERATOR_SESSION_COOKIE}=tok123`);
		expect(header).toContain("HttpOnly");
		expect(header).toContain("SameSite=Lax");
		expect(header).toContain("Path=/");
		expect(header).toContain("Secure");
		expect(header.toLowerCase()).not.toContain("domain=");

		const cleared = operatorClearSessionCookieHeader(true);
		expect(cleared).toContain("Max-Age=0");
		expect(cleared.toLowerCase()).not.toContain("domain=");

		expect(safeOperatorRedirect("/operator/campaigns?page=2")).toBe("/operator/campaigns?page=2");
		expect(safeOperatorRedirect("//evil.com/steal")).toBe("/operator/campaigns");
		expect(safeOperatorRedirect("https://evil.com")).toBe("/operator/campaigns");
		expect(safeOperatorRedirect("/operator/test\r\nSet-Cookie: x=1")).toBe("/operator/campaigns");
	});

	test("verifies RS256 Cloudflare Access JWTs with JWKS cache and rejects aud mismatch", async () => {
		const keyPair = await crypto.subtle.generateKey(
			{
				name: "RSASSA-PKCS1-v1_5",
				modulusLength: 2048,
				publicExponent: new Uint8Array([1, 0, 1]),
				hash: "SHA-256",
			},
			true,
			["sign", "verify"],
		);
		const publicJwk = { ...(await crypto.subtle.exportKey("jwk", keyPair.publicKey)), kid: "test-key-1" };

		async function signJwt(claims: Record<string, unknown>): Promise<string> {
			const headerB64 = toBase64Url(JSON.stringify({ alg: "RS256", typ: "JWT", kid: "test-key-1" }));
			const payloadB64 = toBase64Url(JSON.stringify(claims));
			const signingInput = new TextEncoder().encode(`${headerB64}.${payloadB64}`);
			const sig = new Uint8Array(await crypto.subtle.sign("RSASSA-PKCS1-v1_5", keyPair.privateKey, signingInput));
			return `${headerB64}.${payloadB64}.${toBase64Url(sig)}`;
		}

		let jwksFetches = 0;
		const mockFetch: typeof fetch = async () => {
			jwksFetches++;
			return Response.json({ keys: [publicJwk] });
		};
		const kvCache = new MemoryKvCache();
		const nowSec = Math.floor(Date.now() / 1000);

		const validJwt = await signJwt({
			iss: "https://enflame.cloudflareaccess.com",
			aud: ["aud-spamreport-prod"],
			sub: "operator@enflamemedia.com",
			exp: nowSec + 300,
			iat: nowSec - 10,
		});

		const cfEnv = {
			CF_ACCESS_TEAM_DOMAIN: "enflame.cloudflareaccess.com",
			CF_ACCESS_AUD: "aud-spamreport-prod",
		};

		expect(await verifyCloudflareAccessJwt(validJwt, cfEnv, { fetchImpl: mockFetch, cache: kvCache })).toBe(true);
		// Second call hits KV cache without re-fetching JWKS
		expect(await verifyCloudflareAccessJwt(validJwt, cfEnv, { fetchImpl: mockFetch, cache: kvCache })).toBe(true);
		expect(jwksFetches).toBe(1);

		// Valid signature for ANOTHER app's AUD MUST be rejected!
		const wrongAudJwt = await signJwt({
			iss: "https://enflame.cloudflareaccess.com",
			aud: ["aud-other-internal-app"],
			exp: nowSec + 300,
			iat: nowSec - 10,
		});
		expect(await verifyCloudflareAccessJwt(wrongAudJwt, cfEnv, { fetchImpl: mockFetch, cache: kvCache })).toBe(false);
	});
});
