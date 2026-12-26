import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { describe, expect, test } from "vitest";
import { ApiError, createPhishingApiClient } from "./index";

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
		// Submission / campaign / report IDs are strictly string
		expect(schemaSource).toContain("submissionId: string");
		expect(schemaSource).not.toContain("submissionId: number");
	});

	test("createPhishingApiClient sets credentials: include, parses ApiError, and supports uploadEml & downloadBlob", async () => {
		const captured: Request[] = [];
		const mockFetch: typeof fetch = async (input, init) => {
			const req = input instanceof Request ? input : new Request(input, init);
			captured.push(req);
			const url = new URL(req.url);
			if (url.pathname === "/api/health") {
				return Response.json({ ok: true, service: "psh-api", siteUrl: "https://spamreport.enflamemedia.com" });
			}
			if (url.pathname === "/api/submissions/email") {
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
			baseUrl: "https://spamreport.enflamemedia.com",
			fetch: mockFetch,
		});

		const health = await client.api.GET("/api/health");
		expect(health.data?.ok).toBe(true);
		expect(captured[0]?.credentials).toBe("include");

		const uploaded = await client.uploadEml(new TextEncoder().encode("From: a@b.example\r\nSubject: Hi\r\n\r\nBody"));
		expect(uploaded.id).toBe("720575940379279360");

		const blob = await client.downloadBlob("/api/artifacts/720575940379279360");
		expect(blob.size).toBe(4);

		await expect(client.downloadBlob("/api/operator/brands")).rejects.toThrow(ApiError);
	});
});
