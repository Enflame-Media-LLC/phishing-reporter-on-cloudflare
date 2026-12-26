function toUint8Array(input: string | Uint8Array): Uint8Array<ArrayBuffer> {
	if (typeof input === "string") {
		return new TextEncoder().encode(input);
	}
	const copy = new Uint8Array(new ArrayBuffer(input.byteLength));
	copy.set(input);
	return copy;
}

export function bytesToHex(bytes: Uint8Array): string {
	let hex = "";
	for (const byte of bytes) {
		hex += byte.toString(16).padStart(2, "0");
	}
	return hex;
}

export function bytesToBase64Url(bytes: Uint8Array): string {
	let binary = "";
	for (const byte of bytes) {
		binary += String.fromCharCode(byte);
	}
	return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
}

export function base64UrlToBytes(input: string): Uint8Array<ArrayBuffer> {
	const normalized = input.replace(/-/g, "+").replace(/_/g, "/");
	const padding = normalized.length % 4 === 0 ? "" : "=".repeat(4 - (normalized.length % 4));
	const binary = atob(normalized + padding);
	const out = new Uint8Array(new ArrayBuffer(binary.length));
	for (let i = 0; i < binary.length; i++) {
		out[i] = binary.charCodeAt(i);
	}
	return out;
}

export async function sha256Bytes(input: string | Uint8Array): Promise<Uint8Array<ArrayBuffer>> {
	const digest = await crypto.subtle.digest("SHA-256", toUint8Array(input));
	return new Uint8Array(digest);
}

export async function sha256Hex(input: string | Uint8Array): Promise<string> {
	return bytesToHex(await sha256Bytes(input));
}

export async function hmacSha256Base64Url(secret: string | Uint8Array, message: string | Uint8Array): Promise<string> {
	const key = await crypto.subtle.importKey("raw", toUint8Array(secret), { name: "HMAC", hash: "SHA-256" }, false, [
		"sign",
	]);
	const sig = await crypto.subtle.sign("HMAC", key, toUint8Array(message));
	return bytesToBase64Url(new Uint8Array(sig));
}

export function stableStringify(value: unknown): string {
	if (value === null || typeof value !== "object") {
		return JSON.stringify(value);
	}
	if (Array.isArray(value)) {
		return `[${value.map((item) => stableStringify(item)).join(",")}]`;
	}
	const entries = Object.entries(value as Record<string, unknown>)
		.filter(([, v]) => v !== undefined)
		.sort(([a], [b]) => a.localeCompare(b));
	return `{${entries.map(([k, v]) => `${JSON.stringify(k)}:${stableStringify(v)}`).join(",")}}`;
}

export async function hashStableJson(value: unknown): Promise<string> {
	return sha256Hex(stableStringify(value));
}

/** Constant-time byte comparison to prevent timing side-channels without `node:crypto`. */
export function constantTimeEqual(a: string | Uint8Array, b: string | Uint8Array): boolean {
	const left = toUint8Array(a);
	const right = toUint8Array(b);
	if (left.byteLength !== right.byteLength) return false;
	let diff = 0;
	for (let i = 0; i < left.byteLength; i++) {
		diff |= left[i]! ^ right[i]!;
	}
	return diff === 0;
}
