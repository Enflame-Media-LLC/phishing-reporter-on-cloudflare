import { env } from "cloudflare:test";
import { createAbuseRepo, createD1Db, createMailIngestRepo, MemoryDistributedLock, R2BlobStore } from "@phishing/db";
import { applyD1Migrations } from "@phishing/db/test-helpers";
import type { CloudflareEnv, QueueJobMessage } from "@phishing/shared";
import { generateId } from "@phishing/shared";
import { beforeAll, describe, expect, it, vi } from "vitest";
import { type InboundEmailMessage, handleInboundEmail } from "./inbound";

function makeEmailEnv() {
	const base = env as unknown as CloudflareEnv;
	const priority: QueueJobMessage[] = [];
	const testEnv: CloudflareEnv = {
		...base,
		SITE_URL: "https://spamreport.enflamemedia.com",
		REPLY_DOMAIN: "spamreport.enflamemedia.com",
		INTAKE_ADDRESS: "report@spamreport.enflamemedia.com",
		MAIL_FROM: "support@spamreport.enflamemedia.com",
		MAIL_RETURN_PATH: "bounces@spamreport.enflamemedia.com",
		PRIORITY_QUEUE: {
			send: vi.fn(async (msg: QueueJobMessage) => {
				priority.push(msg);
			}),
			sendBatch: vi.fn(async () => {}),
		} as unknown as Queue<QueueJobMessage>,
	};
	return { testEnv, priority };
}

function makeMessage(params: { from: string; to: string; rawText: string }): InboundEmailMessage {
	const bytes = new TextEncoder().encode(params.rawText);
	return {
		from: params.from,
		to: params.to,
		headers: new Headers(),
		rawSize: bytes.byteLength,
		raw: new ReadableStream<Uint8Array>({
			start(controller) {
				controller.enqueue(bytes);
				controller.close();
			},
		}),
		setReject: vi.fn(),
	};
}

describe("Task 14 (PSH-14): Cloudflare Email Routing inbound Worker", () => {
	beforeAll(async () => {
		const base = env as unknown as CloudflareEnv;
		await applyD1Migrations(base.DB);
	});

	it("ingests phishing email to report@spamreport.enflamemedia.com and deduplicates re-delivery via MailIngestRepo", async () => {
		const { testEnv, priority } = makeEmailEnv();
		const rawText = [
			"From: victim@user.example",
			"To: report@spamreport.enflamemedia.com",
			`Message-ID: <intake-${generateId().toString()}@user.example>`,
			"Subject: Phishing Alert: Verify Account",
			"",
			"Click https://phish-intake.example/verify now!",
		].join("\r\n");

		const first = await handleInboundEmail(
			makeMessage({ from: "victim@user.example", to: "report@spamreport.enflamemedia.com", rawText }),
			testEnv,
		);
		expect(first.route).toBe("intake");
		expect(first.deduplicated).toBe(false);
		expect(first.submissionIds).toHaveLength(1);
		expect(priority.filter((m) => m.jobType === "analyze_email")).toHaveLength(1);

		// Re-delivering exact same message is idempotent — 0 duplicate submissions or queue sends!
		const second = await handleInboundEmail(
			makeMessage({ from: "victim@user.example", to: "report@spamreport.enflamemedia.com", rawText }),
			testEnv,
		);
		expect(second.deduplicated).toBe(true);
		expect(priority.filter((m) => m.jobType === "analyze_email")).toHaveLength(1);

		const ingestRepo = createMailIngestRepo({ db: createD1Db(testEnv.DB) });
		const ledger = await ingestRepo.getByIngestKey(first.ingestKey);
		expect(ledger?.route).toBe("intake");
		expect(ledger?.terminal).toBe(true);
	});

	it("correlates replies via abuse-<token>@spamreport.enflamemedia.com, our Message-ID, OR provider-rewritten Message-ID and DSN bounces", async () => {
		const { testEnv, priority } = makeEmailEnv();
		const db = createD1Db(testEnv.DB);
		const blobs = new R2BlobStore(testEnv.ARTIFACTS_BUCKET);
		const locks = new MemoryDistributedLock();
		const abuseRepo = createAbuseRepo({ db, blobs, locks });

		const { report, targets } = await abuseRepo.createReportWithTargets({
			trackingTokenHash: `tok-${generateId().toString()}`,
			requestPayloadHash: "req-hash",
			allegationCategory: "phishing",
			description: "Phishing site",
			targets: [
				{
					ordinal: 0,
					originalInput: "https://evil-reply.example",
					originalInputs: ["https://evil-reply.example"],
					normalizedTarget: "evil-reply.example",
					targetType: "domain",
				},
			],
		});
		const route = await abuseRepo.createRoute({
			reportId: report.id,
			targetId: targets[0]!.id,
			routeKey: `email:abuse@isp.example:${generateId().toString()}`,
			providerRegistryKey: "isp-example",
			providerDisplayName: "ISP Example",
			routeType: "email",
			verifiedEmail: "abuse@isp.example",
			resolverProvenance: {},
			resolutionSnapshot: {},
			status: "awaiting_provider_reply",
		});

		const token = "a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718";
		const replyAddress = `abuse-${token}@spamreport.enflamemedia.com`;
		const ourMessageId = `<abuse-${token}@spamreport.enflamemedia.com>`;
		const providerMessageId = `<cf-provider-${generateId().toString()}@mail.cloudflare.net>`;

		// Record outbound mail with BOTH generated Message-ID (in messageId) and provider-rewritten Message-ID (in references)
		await abuseRepo.recordMailMessage({
			reportId: report.id,
			routeId: route.id,
			direction: "outbound",
			kind: "initial_report",
			status: "sent",
			messageId: ourMessageId,
			references: [providerMessageId],
			replyAddress,
			correlationKey: token,
			fromAddress: "support@spamreport.enflamemedia.com",
			toAddresses: ["abuse@isp.example"],
			subject: "Abuse Report",
			occurredAt: new Date(),
		});

		// 1. Reply addressed directly to abuse-<token>@spamreport.enflamemedia.com
		const replyByToken = await handleInboundEmail(
			makeMessage({
				from: "abuse@isp.example",
				to: replyAddress,
				rawText: [
					"From: abuse@isp.example",
					`To: ${replyAddress}`,
					`Message-ID: <isp-reply-1-${generateId().toString()}@isp.example>`,
					"Subject: Re: Abuse Report [Ticket #42]",
					"",
					"We have suspended the account.",
				].join("\r\n"),
			}),
			testEnv,
		);
		expect(replyByToken.route).toBe("reply");
		expect(replyByToken.correlatedRouteId).toBe(route.id.toString());

		// 2. Reply referencing Cloudflare's provider-rewritten Message-ID (sent to support@ instead of abuse-<token>@)
		const replyByProviderId = await handleInboundEmail(
			makeMessage({
				from: "abuse@isp.example",
				to: "support@spamreport.enflamemedia.com",
				rawText: [
					"From: abuse@isp.example",
					"To: support@spamreport.enflamemedia.com",
					`In-Reply-To: ${providerMessageId}`,
					`Message-ID: <isp-reply-2-${generateId().toString()}@isp.example>`,
					"Subject: Re: Abuse Report",
					"",
					"Confirmed taken down.",
				].join("\r\n"),
			}),
			testEnv,
		);
		expect(replyByProviderId.route).toBe("reply");
		expect(replyByProviderId.correlatedRouteId).toBe(route.id.toString());

		// 3. DSN bounce to bounces@spamreport.enflamemedia.com referencing our generated Message-ID
		const bounceRes = await handleInboundEmail(
			makeMessage({
				from: "MAILER-DAEMON@mx.isp.example",
				to: "bounces@spamreport.enflamemedia.com",
				rawText: [
					"From: MAILER-DAEMON@mx.isp.example",
					"To: bounces@spamreport.enflamemedia.com",
					`Message-ID: <dsn-${generateId().toString()}@mx.isp.example>`,
					"Subject: Undelivered Mail Returned to Sender",
					"",
					"Status: 5.1.1",
					"Diagnostic-Code: smtp; 550 5.1.1 User unknown",
					`Original-Message-ID: ${ourMessageId}`,
				].join("\r\n"),
			}),
			testEnv,
		);
		expect(bounceRes.route).toBe("reply");
		expect(bounceRes.correlatedRouteId).toBe(route.id.toString());
		expect(bounceRes.deliveryOutcome).toBe("permanent");
		expect(priority.filter((m) => m.jobType === "classify_provider_reply").length).toBeGreaterThanOrEqual(3);

		// 4. Uncorrelated random email is ignored cleanly (never loose sender/subject matching!)
		const randomRes = await handleInboundEmail(
			makeMessage({
				from: "abuse@isp.example",
				to: "unknown@spamreport.enflamemedia.com",
				rawText: [
					"From: abuse@isp.example",
					"To: unknown@spamreport.enflamemedia.com",
					`Message-ID: <random-${generateId().toString()}@isp.example>`,
					"Subject: Re: Abuse Report",
					"",
					"Unrelated message without token or Message-ID.",
				].join("\r\n"),
			}),
			testEnv,
		);
		expect(randomRes.route).toBe("ignored");
	});
});
