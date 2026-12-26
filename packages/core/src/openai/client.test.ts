import { describe, expect, test } from "vitest";
import { MemoryKvCache } from "../cache/kv_cache";
import { envBool, envInt, envString } from "../config/env";
import {
	base64UrlToBytes,
	bytesToBase64Url,
	constantTimeEqual,
	hashStableJson,
	hmacSha256Base64Url,
	sha256Hex,
	stableStringify,
} from "../util/hash";
import { getOpenAIClient, llmRateLimitRetryAfterMs, OPTIONAL_CALL_TIMEOUT_MS, optionalOpenAIClient } from "./client";

describe("Runtime env helpers, Web Crypto hash helpers, KV cache, and Cloudflare AI Gateway OpenAI client", () => {
	test("envBool, envInt, and envString parse explicit env records with zero process.env reads", () => {
		const env = {
			FLAG_ON: "true",
			FLAG_ONE: "1",
			FLAG_YES: "yes",
			FLAG_ON_WORD: "on",
			FLAG_OFF: "0",
			FLAG_FALSE: "false",
			FLAG_NO: "no",
			FLAG_OFF_WORD: "off",
			FLAG_INVALID: "maybe",
			NUM: "42",
			BAD_NUM: "abc",
			STR: "  hello  ",
			BLANK: "   ",
			NON_STR: 123,
		};
		expect(envBool(env, "FLAG_ON", false)).toBe(true);
		expect(envBool(env, "FLAG_ONE", false)).toBe(true);
		expect(envBool(env, "FLAG_YES", false)).toBe(true);
		expect(envBool(env, "FLAG_ON_WORD", false)).toBe(true);
		expect(envBool(env, "FLAG_OFF", true)).toBe(false);
		expect(envBool(env, "FLAG_FALSE", true)).toBe(false);
		expect(envBool(env, "FLAG_NO", true)).toBe(false);
		expect(envBool(env, "FLAG_OFF_WORD", true)).toBe(false);
		expect(envBool(env, "FLAG_INVALID", true)).toBe(true);
		expect(envBool(env, "MISSING", true)).toBe(true);
		expect(envInt(env, "NUM", 10)).toBe(42);
		expect(envInt(env, "BAD_NUM", 10)).toBe(10);
		expect(envInt(env, "MISSING", 10)).toBe(10);
		expect(envString(env, "STR", "fallback")).toBe("hello");
		expect(envString(env, "BLANK", "fallback")).toBe("fallback");
		expect(envString(env, "NON_STR", "fallback")).toBe("fallback");
		expect(envString(env, "MISSING", "fallback")).toBe("fallback");
	});

	test("Web Crypto hash helpers produce deterministic SHA-256, stable JSON hash, base64url, constantTimeEqual, and HMAC", async () => {
		expect(await sha256Hex("hello")).toBe("2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824");
		expect(await sha256Hex(new TextEncoder().encode("hello"))).toBe(
			"2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824",
		);
		expect(stableStringify({ b: [2, null, { z: 1, a: 2, skip: undefined }], a: 1 })).toBe(
			'{"a":1,"b":[2,null,{"a":2,"z":1}]}',
		);
		expect(await hashStableJson({ b: 2, a: 1 })).toBe(await hashStableJson({ a: 1, b: 2 }));

		for (const sample of ["a", "ab", "abc", "abcd", "hello-world?!"]) {
			const encoded = bytesToBase64Url(new TextEncoder().encode(sample));
			expect(encoded).not.toMatch(/[+/=]/);
			expect(new TextDecoder().decode(base64UrlToBytes(encoded))).toBe(sample);
		}

		expect(constantTimeEqual("abc", "abc")).toBe(true);
		expect(constantTimeEqual("abc", "abd")).toBe(false);
		expect(constantTimeEqual("abc", "abcd")).toBe(false);
		expect(constantTimeEqual(new Uint8Array([1, 2, 3]), new Uint8Array([1, 2, 3]))).toBe(true);
		expect(constantTimeEqual(new Uint8Array([1, 2, 3]), new Uint8Array([1, 2, 4]))).toBe(false);

		const mac = await hmacSha256Base64Url("secret", "payload");
		expect(mac.length).toBeGreaterThan(20);
		expect(mac).toBe(await hmacSha256Base64Url("secret", "payload"));
	});

	test("MemoryKvCache supports TTL expiration, JSON round-trip, and deletion", async () => {
		let nowMs = 1_000_000;
		const cache = new MemoryKvCache(() => nowMs);
		await cache.setJson("k1", { ok: true }, 60);
		expect(await cache.getJson<{ ok: boolean }>("k1")).toEqual({ ok: true });
		nowMs += 61_000;
		expect(await cache.getJson("k1")).toBeNull();
		await cache.setText("t1", "val", 60);
		expect(await cache.getText("t1")).toBe("val");
		await cache.delete("t1");
		expect(await cache.getText("t1")).toBeNull();
	});

	test("getOpenAIClient routes through Cloudflare AI Gateway with cf-aig-authorization and optionalOpenAIClient returns undefined without key", () => {
		expect(OPTIONAL_CALL_TIMEOUT_MS).toBe(45_000);
		expect(optionalOpenAIClient({})).toBeUndefined();
		expect(() => getOpenAIClient({})).toThrow(/OPENAI_API_KEY/i);

		const client = getOpenAIClient({
			OPENAI_API_KEY: "sk-test-key",
			AI_GATEWAY_BASE_URL: "https://gateway.ai.cloudflare.com/v1/acct/psh/openai",
			CF_AIG_TOKEN: "aig-secret-token",
		});
		expect(client.baseURL).toBe("https://gateway.ai.cloudflare.com/v1/acct/psh/openai");
		expect(client.defaultHeaders["cf-aig-authorization"]).toBe("Bearer aig-secret-token");

		expect(llmRateLimitRetryAfterMs({ status: 429, headers: new Headers({ "retry-after": "15" }) })).toBe(15_000);
		expect(llmRateLimitRetryAfterMs({ status: 500 })).toBeUndefined();
	});
});
