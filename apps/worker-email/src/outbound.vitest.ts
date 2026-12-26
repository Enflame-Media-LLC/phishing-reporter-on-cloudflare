import { env } from "cloudflare:test";
import { abuseMailMessages, createAbuseRepo, createD1Db, MemoryDistributedLock, R2BlobStore } from "@phishing/db";
import { applyD1Migrations } from "@phishing/db/test-helpers";
import type { CloudflareEnv } from "@phishing/shared";
import { generateId } from "@phishing/shared";
import { eq } from "drizzle-orm";
import { beforeAll, describe, expect, it, vi } from "vitest";
import { classifySendError, sendAbuseMailDirect } from "./outbound";

describe("Task 15 (PSH-15): Cloudflare Email Sending outbound adapter & dual Message-ID persistence", () => {
	beforeAll(async () => {
		const base = env as unknown as CloudflareEnv;
		await applyD1Migrations(base.DB);
	});

	it("archives raw MIME to R2 BEFORE send, persists both generated and provider-rewritten Message-IDs in D1", async () => {
		const base = env as unknown as CloudflareEnv;
		const db = createD1Db(base.DB);
		const blobs = new R2BlobStore(base.ARTIFACTS_BUCKET);
		const locks = new MemoryDistributedLock();
		const abuseRepo = createAbuseRepo({ db, blobs, locks });

		const { report, targets } = await abuseRepo.createReportWithTargets({
			trackingTokenHash: `tok-${generateId().toString()}`,
			requestPayloadHash: "req-hash",
			allegationCategory: "phishing",
			description: "Outbound send test",
			targets: [
				{
					ordinal: 0,
					originalInput: "https://evil-out.example",
					originalInputs: ["https://evil-out.example"],
					normalizedTarget: "evil-out.example",
					targetType: "domain",
				},
			],
		});
		const route = await abuseRepo.createRoute({
			reportId: report.id,
			targetId: targets[0]!.id,
			routeKey: `email:abuse@host.example:${generateId().toString()}`,
			providerRegistryKey: "host-example",
			providerDisplayName: "Host Example",
			routeType: "email",
			verifiedEmail: "abuse@host.example",
			resolverProvenance: {},
			resolutionSnapshot: {},
			status: "queued",
		});

		let artifactArchivedBeforeSend = false;
		const rewrittenProviderId = `<cf-assigned-${generateId().toString()}@mail.cloudflare.net>`;
		const rawMime = [
			"From: support@spamreport.enflamemedia.com",
			"To: abuse@host.example",
			"Reply-To: abuse-0123456789abcdef0123456789abcdef0123456789abcdef@spamreport.enflamemedia.com",
			"Message-ID: <abuse-0123456789abcdef0123456789abcdef0123456789abcdef@spamreport.enflamemedia.com>",
			"Subject: Phishing Takedown",
			"",
			"Please suspend evil-out.example.",
		].join("\r\n");

		const mockSender = {
			send: vi.fn(async () => {
				// Verify raw MIME was already written to R2 & D1 preflight BEFORE send() was invoked!
				const rows = await db.select().from(abuseMailMessages).where(eq(abuseMailMessages.routeId, route.id));
				artifactArchivedBeforeSend =
					rows.length === 1 && rows[0]?.rawArtifactId !== null && rows[0]?.status === "sending";
				return { messageId: rewrittenProviderId };
			}),
		};

		const testEnv: CloudflareEnv = {
			...base,
			EMAIL_SENDER: mockSender,
		};

		const result = await sendAbuseMailDirect(
			{
				reportId: report.id.toString(),
				routeId: route.id.toString(),
				from: "support@spamreport.enflamemedia.com",
				to: ["abuse@host.example"],
				replyTo: "abuse-0123456789abcdef0123456789abcdef0123456789abcdef@spamreport.enflamemedia.com",
				messageId: "<abuse-0123456789abcdef0123456789abcdef0123456789abcdef@spamreport.enflamemedia.com>",
				subject: "Phishing Takedown",
				rawMimeBytes: new TextEncoder().encode(rawMime),
			},
			testEnv,
		);

		expect(artifactArchivedBeforeSend).toBe(true);
		expect(result.ok).toBe(true);
		if (result.ok) {
			expect(result.providerMessageId).toBe(rewrittenProviderId);
		}

		// Both generated Message-ID (messageId) AND provider-assigned messageId (in references) are persisted in D1!
		const [persisted] = await db.select().from(abuseMailMessages).where(eq(abuseMailMessages.routeId, route.id));
		expect(persisted?.status).toBe("sent");
		expect(persisted?.messageId).toBe(
			"<abuse-0123456789abcdef0123456789abcdef0123456789abcdef@spamreport.enflamemedia.com>",
		);
		expect(persisted?.references).toContain(rewrittenProviderId);
		expect(persisted?.replyAddress).toBe(
			"abuse-0123456789abcdef0123456789abcdef0123456789abcdef@spamreport.enflamemedia.com",
		);
	});

	it("classifies permanent (5xx/policy), temporary (4xx/rate-limit), and unknown (timeout/network) send errors", () => {
		expect(classifySendError(new Error("550 5.1.1 User unknown")).kind).toBe("permanent");
		expect(classifySendError(new Error("Recipient address rejected by policy")).kind).toBe("permanent");
		expect(classifySendError(new Error("451 4.7.1 Greylisted, try again later")).kind).toBe("temporary");
		expect(classifySendError(new Error("429 Too many requests")).kind).toBe("temporary");
		expect(classifySendError(new Error("ETIMEDOUT waiting for upstream ack")).kind).toBe("unknown");
		expect(classifySendError(new Error("Socket closed unexpectedly after DATA")).kind).toBe("unknown");
	});
});
