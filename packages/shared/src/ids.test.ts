import { describe, expect, test } from "vitest";

import {
	BrowserBridgeStartRequestSchema,
	BrowserBridgeTaskStatusSchema,
	DEFAULT_MAIL_FROM,
	DEFAULT_REPLY_DOMAIN,
	DEFAULT_SITE_URL,
	generateId,
	generateIdString,
	idList,
	isId,
	MAX_ID,
	OriginProbeSliceRequestSchema,
	parseId,
	QUEUE_NAMES,
	QUEUE_TIERS,
	QueueJobMessageSchema,
	tierForJobType,
} from "./index";

describe("Snowflake IDs (packages/shared)", () => {
	test("generateId and generateIdString produce valid positive 64-bit Snowflake IDs", () => {
		const id = generateId();
		const idStr = generateIdString();

		expect(typeof id).toBe("bigint");
		expect(id > 0n).toBe(true);
		expect(id <= MAX_ID).toBe(true);
		expect(/^\d{1,19}$/.test(idStr)).toBe(true);
		expect(isId(idStr)).toBe(true);
	});

	test("parseId preserves bit-exact 64-bit Snowflake IDs above Number.MAX_SAFE_INTEGER", () => {
		const largeSnowflake = "720575940379279361";
		expect(BigInt(largeSnowflake) > BigInt(Number.MAX_SAFE_INTEGER)).toBe(true);
		expect(parseId(largeSnowflake)).toBe(720575940379279361n);
		expect(parseId(MAX_ID.toString())).toBe(MAX_ID);
	});

	test("parseId rejects values above MAX_ID, negative values, and non-numeric strings", () => {
		expect(parseId("9223372036854775808")).toBeUndefined();
		expect(parseId("-1")).toBeUndefined();
		expect(parseId("abc")).toBeUndefined();
		expect(parseId("")).toBeUndefined();
		expect(isId("9223372036854775808")).toBe(false);
	});

	test("idList normalizes single bigint or readonly bigint array", () => {
		expect(idList(42n)).toEqual([42n]);
		expect(idList([1n, 2n])).toEqual([1n, 2n]);
	});
});

describe("Queue tiers and message contracts (packages/shared)", () => {
	test("exposes exactly the 3 lean Queue tiers and 4 physical Queue names", () => {
		expect(QUEUE_TIERS).toEqual(["priority", "bulk", "visit"]);
		expect(QUEUE_NAMES).toEqual({
			priority: "psh-priority-queue",
			bulk: "psh-bulk-queue",
			visit: "psh-visit-queue",
			dlq: "psh-dead-letter-queue",
		});
	});

	test("QueueJobMessageSchema validates messages for all 3 tiers and rejects invalid Snowflake IDs", () => {
		for (const tier of QUEUE_TIERS) {
			const parsed = QueueJobMessageSchema.parse({
				jobId: "720575940379279361",
				jobType: tier === "visit" ? "visit_website" : tier === "bulk" ? "check_site_liveness" : "send_email",
				tier,
				submissionId: "720575940379279362",
			});
			expect(parsed.tier).toBe(tier);
		}

		expect(
			QueueJobMessageSchema.safeParse({
				jobId: "not-a-snowflake",
				jobType: "send_email",
				tier: "priority",
			}).success,
		).toBe(false);
	});

	test("tierForJobType maps urgent reporting, bulk background, and visit workloads deterministically", () => {
		const priorityJobs = [
			"analyze_email",
			"resolve_report",
			"monitor_provider_reply",
			"classify_provider_reply",
			"poll_provider_correspondence",
			"find_provider_receipt",
			"send_email",
			"run_portal",
			"submit_provider",
			"investigate_report",
			"investigate_joined_case",
			"report_host_move",
			"link_campaign",
			"share_campaign",
			"check_malware_proof",
		] as const;
		const bulkJobs = [
			"follow_up_provider_decision",
			"watch_redirector",
			"escalate_target",
			"describe_campaign",
			"send_brand_reports",
			"discover_brand_channel",
			"report_origin_host",
			"discover_origin_host",
			"search_campaign_kits",
			"analyze_kit_sibling",
			"check_site_liveness",
			"probe_collected_host",
			"sweep_x_ads_repository",
			"lookup_x_ads_for_case",
			"nrd_ns_lookup_batch",
		] as const;

		for (const job of priorityJobs) {
			expect(tierForJobType(job)).toBe("priority");
		}
		for (const job of bulkJobs) {
			expect(tierForJobType(job)).toBe("bulk");
		}
		expect(tierForJobType("visit_website")).toBe("visit");
	});
});

describe("Site defaults and async container bridge contracts (packages/shared)", () => {
	test("defaults target spamreport.enflamemedia.com", () => {
		expect(DEFAULT_SITE_URL).toBe("https://spamreport.enflamemedia.com");
		expect(DEFAULT_REPLY_DOMAIN).toBe("spamreport.enflamemedia.com");
		expect(DEFAULT_MAIL_FROM).toBe("support@spamreport.enflamemedia.com");
	});

	test("validates async startTask/getTaskStatus bridge schemas", () => {
		const startReq = BrowserBridgeStartRequestSchema.parse({
			taskId: "task_123",
			kind: "visit",
			targetUrl: "https://evil.example/login",
			egress: "phishing",
			submissionId: "720575940379279361",
			callback: {
				workflowName: "WEBSITE_VISIT_WORKFLOW",
				instanceId: "wf_123",
				eventType: "visit-complete",
				token: "hmac_token_abc_1234567890",
			},
		});
		expect(startReq.kind).toBe("visit");

		expect(
			BrowserBridgeStartRequestSchema.safeParse({
				taskId: "task_short_tok",
				kind: "visit",
				targetUrl: "https://evil.example/login",
				egress: "phishing",
				submissionId: "720575940379279361",
				callback: {
					workflowName: "WEBSITE_VISIT_WORKFLOW",
					instanceId: "wf_123",
					eventType: "visit-complete",
					token: "short",
				},
			}).success,
		).toBe(false);

		const status = BrowserBridgeTaskStatusSchema.parse({
			taskId: "task_123",
			status: "completed",
			artifactKeys: ["blobs/ab/cd/" + "a".repeat(64)],
		});
		expect(status.status).toBe("completed");

		const slice = OriginProbeSliceRequestSchema.parse({
			taskId: "probe_1",
			domain: "evil.example",
			cidr: "198.51.100.0/24",
			expectedKitHashes: ["b".repeat(64)],
			callback: {
				workflowName: "ORIGIN_SWEEP_WORKFLOW",
				instanceId: "wf_999",
				eventType: "slice-complete",
				token: "hmac_token_xyz_1234567890",
			},
		});
		expect(slice.cidr).toBe("198.51.100.0/24");
	});
});
