import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { describe, expect, test } from "vitest";
import { ApiError, createPhishingApiClient, parseApiError } from "./index";

interface OpenApiDocument {
	openapi: string;
	info: { title: string; version: string };
	paths: Record<
		string,
		Record<
			string,
			{
				operationId?: string;
				responses?: Record<string, unknown>;
			}
		>
	>;
}

describe("Task 13 (PSH-13): OpenAPI 3.1 contract, Snowflake string typing & typed client wrapper", () => {
	test("committed openapi.json is valid OpenAPI 3.1 with unique operationIds across public and operator endpoints", () => {
		const specPath = resolve(import.meta.dirname, "../openapi.json");
		const doc = JSON.parse(readFileSync(specPath, "utf8")) as OpenApiDocument;
		expect(doc.openapi).toBe("3.1.0");
		expect(doc.info.title).toContain("Phishing Support");

		const operationIds = new Set<string>();
		let publicOps = 0;
		let operatorOps = 0;

		for (const [path, methods] of Object.entries(doc.paths)) {
			for (const [method, operation] of Object.entries(methods)) {
				if (!["get", "post", "put", "patch", "delete"].includes(method)) continue;
				expect(operation.operationId, `${method.toUpperCase()} ${path}`).toBeTruthy();
				expect(operationIds.has(operation.operationId!), `duplicate operationId ${operation.operationId}`).toBe(false);
				operationIds.add(operation.operationId!);
				expect(Object.keys(operation.responses ?? {}).length, `${method} ${path} responses`).toBeGreaterThan(0);
				if (path.startsWith("/api/operator/")) operatorOps++;
				else publicOps++;
			}
		}

		expect(publicOps).toBeGreaterThanOrEqual(12);
		expect(operatorOps).toBeGreaterThanOrEqual(25);
	});

	test("generated schema.d.ts represents all Snowflake IDs as strings and never numbers", () => {
		const schemaPath = resolve(import.meta.dirname, "./schema.d.ts");
		const schemaSource = readFileSync(schemaPath, "utf8");
		expect(schemaSource).toContain("export interface paths");
		expect(schemaSource).toContain('"/api/health"');
		expect(schemaSource).toContain('"/api/operator/brands"');
		expect(schemaSource).toContain("submissionId: string");
		expect(schemaSource).not.toContain("submissionId: number");
	});

	test("ApiError & parseApiError parse structured JSON, fallback statusText, and non-JSON bodies", async () => {
		const direct = new ApiError(400, { error: "", code: "BAD", details: { field: "url" } });
		expect(direct.name).toBe("ApiError");
		expect(direct.message).toBe("HTTP 400");
		expect(direct.status).toBe(400);
		expect(direct.code).toBe("BAD");
		expect(direct.details).toEqual({ field: "url" });

		const jsonErr = await parseApiError(
			Response.json({ error: "Denied", code: "UNAUTHORIZED", details: ["x"] }, { status: 401 }),
		);
		expect(jsonErr.status).toBe(401);
		expect(jsonErr.message).toBe("Denied");
		expect(jsonErr.code).toBe("UNAUTHORIZED");
		expect(jsonErr.details).toEqual(["x"]);

		const partialJsonErr = await parseApiError(
			new Response(JSON.stringify({ code: 123 }), {
				status: 422,
				statusText: "Unprocessable",
				headers: { "content-type": "application/json" },
			}),
		);
		expect(partialJsonErr.message).toBe("Unprocessable");
		expect(partialJsonErr.code).toBeUndefined();

		const emptyJsonErr = await parseApiError(
			new Response(JSON.stringify({}), {
				status: 500,
				statusText: "",
				headers: { "content-type": "application/json" },
			}),
		);
		expect(emptyJsonErr.message).toBe("HTTP 500");

		const plainErr = await parseApiError(
			new Response("Gateway Timeout", { status: 504, statusText: "Gateway Timeout" }),
		);
		expect(plainErr.status).toBe(504);
		expect(plainErr.message).toBe("Gateway Timeout");

		const plainNoTextErr = await parseApiError(new Response("err", { status: 502, statusText: "" }));
		expect(plainNoTextErr.message).toBe("HTTP 502");
	});

	test("createPhishingApiClient sets credentials: include and handles raw/multipart uploadEml, downloadBlob, headers, and errors", async () => {
		const captured: Array<{ url: string; method: string; credentials?: string; headers: Headers; isForm: boolean }> =
			[];
		const mockFetch = async (input: RequestInfo | URL, init?: RequestInit): Promise<Response> => {
			const req = input instanceof Request ? input : new Request(input, init);
			const contentType = req.headers.get("content-type") ?? "";
			captured.push({
				url: req.url,
				method: req.method,
				credentials: init?.credentials ?? req.credentials,
				headers: req.headers,
				isForm: contentType.includes("multipart/form-data"),
			});
			const url = new URL(req.url);
			if (url.pathname === "/api/health") {
				return Response.json({ ok: true, service: "psh-api", siteUrl: "https://spamreport.enflamemedia.com" });
			}
			if (url.pathname === "/api/submissions/email") {
				if (req.headers.get("x-fail-upload") === "1") {
					return Response.json({ error: "Payload too large", code: "PAYLOAD_TOO_LARGE" }, { status: 413 });
				}
				return Response.json(
					{
						id: "720575940379279360",
						kind: "email",
						status: "queued",
						siteGroup: null,
						title: "Test Phish",
						deduplicated: false,
					},
					{ status: 201 },
				);
			}
			if (url.pathname === "/api/artifacts/720575940379279360") {
				return new Response(new Uint8Array([1, 2, 3, 4]), {
					status: 200,
					headers: { "content-type": "application/octet-stream" },
				});
			}
			return Response.json({ error: "Operator login required.", code: "UNAUTHORIZED" }, { status: 401 });
		};

		const client = createPhishingApiClient({
			baseUrl: "https://spamreport.enflamemedia.com/",
			fetch: mockFetch,
			headers: { "x-client": "web" },
		});

		const health = await client.api.GET("/api/health");
		expect(health.data?.ok).toBe(true);
		expect(captured[0]?.credentials).toBe("include");
		expect(captured[0]?.url).toBe("https://spamreport.enflamemedia.com/api/health");

		// Raw Uint8Array uploadEml
		const rawUploaded = await client.uploadEml(
			new TextEncoder().encode("From: a@b.example\r\nSubject: Hi\r\n\r\nBody"),
		);
		expect(rawUploaded.id).toBe("720575940379279360");
		expect(captured[1]?.headers.get("content-type")).toBe("message/rfc822");
		expect(captured[1]?.headers.get("x-client")).toBe("web");
		expect(captured[1]?.credentials).toBe("include");

		// Multipart filename + turnstileToken + Blob uploadEml
		const blobUploaded = await client.uploadEml(new Blob(["eml-body"]), {
			filename: "phish.eml",
			turnstileToken: "ts-tok-123",
		});
		expect(blobUploaded.id).toBe("720575940379279360");
		expect(captured[2]?.isForm).toBe(true);
		expect(captured[2]?.headers.get("cf-turnstile-response")).toBe("ts-tok-123");

		// Multipart filename + ArrayBuffer uploadEml
		await client.uploadEml(new Uint8Array([65, 66]).buffer, { filename: "buf.eml" });
		expect(captured[3]?.isForm).toBe(true);

		// Raw ArrayBuffer uploadEml
		await client.uploadEml(new Uint8Array([65, 66]).buffer);
		expect(captured[4]?.headers.get("content-type")).toBe("message/rfc822");

		// downloadBlob with path without leading slash + custom headers
		const blob = await client.downloadBlob("api/artifacts/720575940379279360", {
			headers: { "x-custom": "yes" },
		});
		expect(blob.size).toBe(4);
		expect(captured[5]?.url).toBe("https://spamreport.enflamemedia.com/api/artifacts/720575940379279360");
		expect(captured[5]?.headers.get("x-custom")).toBe("yes");
		expect(captured[5]?.headers.get("x-client")).toBe("web");

		// downloadBlob 401 -> ApiError
		await expect(client.downloadBlob("/api/operator/brands")).rejects.toMatchObject({
			status: 401,
			code: "UNAUTHORIZED",
			message: "Operator login required.",
		});

		// uploadEml 413 -> ApiError
		const failClient = createPhishingApiClient({
			baseUrl: "https://spamreport.enflamemedia.com",
			fetch: mockFetch,
			headers: { "x-fail-upload": "1" },
		});
		await expect(failClient.uploadEml(new Uint8Array([1, 2]))).rejects.toMatchObject({
			status: 413,
			code: "PAYLOAD_TOO_LARGE",
		});
	});
});
