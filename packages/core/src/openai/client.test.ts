import { describe, expect, test } from "vitest";
import { MemoryKvCache } from "../cache/kv_cache";
import { envBool, envInt, envString } from "../config/env";
import { hashStableJson, hmacSha256Base64Url, sha256Hex } from "../util/hash";
import { getOpenAIClient, llmRateLimitRetryAfterMs, OPTIONAL_CALL_TIMEOUT_MS, optionalOpenAIClient } from "./client";

describe("Runtime env helpers, Web Crypto hash helpers, KV cache, and Cloudflare AI Gateway OpenAI client", () => {
	test("envBool, envInt, and envString parse explicit env records with zero process.env reads", () => {
		const env = { FLAG_ON: "true", FLAG_OFF: "0", NUM: "42", BAD_NUM: "abc", STR: "  hello  " };
		expect(envBool(env, "FLAG_ON", false)).toBe(true);
		expect(envBool(env, "FLAG_OFF", true)).toBe(false);
		expect(envBool(env, "MISSING", true)).toBe(true);
		expect(envInt(env, "NUM", 10)).toBe(42);
		expect(envInt(env, "BAD_NUM", 10)).toBe(10);
		expect(envString(env, "STR", "fallback")).toBe("hello");
		expect(envString(env, "MISSING", "fallback")).toBe("fallback");
	});

	test("Web Crypto hash helpers produce deterministic SHA-256, stable JSON hash, and HMAC", async () => {
		expect(await sha256Hex("hello")).toBe("2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824");
		expect(await hashStableJson({ b: 2, a: 1 })).toBe(await hashStableJson({ a: 1, b: 2 }));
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
