import type { AbuseRepo, Job } from "@phishing/db";
import type { CloudflareEnv } from "@phishing/shared";
import { describe, expect, test, vi } from "vitest";
import {
	dispatchToTierQueue,
	enqueueJob,
	isLlmJobType,
	isNonRetryableError,
	JOB_POLICY,
	MAX_QUEUE_DELAY_SECONDS,
	ProviderSubmissionUnknownExternalStateError,
	tierForJobType,
} from "./producer";

describe("Task 16 (PSH-16): Queue producer policy, 12h delay ceiling & error classification", () => {
	test("enforces 43,200s (12h) Cloudflare Queues delay cap and JOB_POLICY passive/supplementary semantics", () => {
		expect(MAX_QUEUE_DELAY_SECONDS).toBe(43_200);
		expect(tierForJobType("send_email")).toBe("priority");
		expect(tierForJobType("nrd_ns_lookup_batch")).toBe("bulk");
		expect(tierForJobType("visit_website")).toBe("visit");

		expect(JOB_POLICY.check_site_liveness.passive).toBe(true);
		expect(JOB_POLICY.classify_provider_reply.passive).toBe(true);
		expect(JOB_POLICY.send_email.passive).toBe(false);

		expect(JOB_POLICY.describe_campaign.supplementary).toBe(true);
		expect(JOB_POLICY.send_brand_reports.supplementary).toBe(true);
		expect(JOB_POLICY.send_email.supplementary).toBe(false);
		expect(JOB_POLICY.visit_website.workflow).toBe("WEBSITE_VISIT_WORKFLOW");
		expect(JOB_POLICY.run_portal.workflow).toBe("PROVIDER_PORTAL_WORKFLOW");
		expect(JOB_POLICY.investigate_report.workflow).toBe("INVESTIGATION_WORKFLOW");
		expect(JOB_POLICY.follow_up_provider_decision.workflow).toBe("FOLLOWUP_WORKFLOW");
		expect(JOB_POLICY.discover_origin_host.workflow).toBe("ORIGIN_SWEEP_WORKFLOW");

		// Lock down the full 31-entry JOB_POLICY matrix so passive/supplementary/llm/workflow flags cannot silently drift.
		expect(JOB_POLICY).toEqual({
			analyze_email: { passive: false, supplementary: false, llm: true },
			resolve_report: { passive: false, supplementary: false, llm: true },
			monitor_provider_reply: { passive: true, supplementary: true, llm: false },
			classify_provider_reply: { passive: true, supplementary: false, llm: true },
			poll_provider_correspondence: { passive: true, supplementary: true, llm: false },
			find_provider_receipt: { passive: true, supplementary: true, llm: false },
			send_email: { passive: false, supplementary: false, llm: false },
			run_portal: { passive: false, supplementary: false, llm: true, workflow: "PROVIDER_PORTAL_WORKFLOW" },
			submit_provider: { passive: false, supplementary: false, llm: false, workflow: "PROVIDER_PORTAL_WORKFLOW" },
			investigate_report: { passive: false, supplementary: false, llm: true, workflow: "INVESTIGATION_WORKFLOW" },
			investigate_joined_case: { passive: false, supplementary: true, llm: true, workflow: "INVESTIGATION_WORKFLOW" },
			follow_up_provider_decision: { passive: false, supplementary: true, llm: true, workflow: "FOLLOWUP_WORKFLOW" },
			watch_redirector: { passive: true, supplementary: true, llm: false },
			report_host_move: { passive: false, supplementary: true, llm: false },
			escalate_target: { passive: false, supplementary: true, llm: true, workflow: "FOLLOWUP_WORKFLOW" },
			describe_campaign: { passive: true, supplementary: true, llm: true },
			send_brand_reports: { passive: false, supplementary: true, llm: false },
			discover_brand_channel: { passive: true, supplementary: true, llm: true },
			report_origin_host: { passive: false, supplementary: true, llm: false, workflow: "ORIGIN_SWEEP_WORKFLOW" },
			discover_origin_host: { passive: true, supplementary: true, llm: false, workflow: "ORIGIN_SWEEP_WORKFLOW" },
			link_campaign: { passive: true, supplementary: true, llm: false },
			share_campaign: { passive: false, supplementary: true, llm: false },
			search_campaign_kits: { passive: true, supplementary: true, llm: false },
			analyze_kit_sibling: { passive: true, supplementary: true, llm: true },
			check_site_liveness: { passive: true, supplementary: true, llm: false },
			visit_website: { passive: false, supplementary: false, llm: true, workflow: "WEBSITE_VISIT_WORKFLOW" },
			probe_collected_host: { passive: true, supplementary: true, llm: false },
			check_malware_proof: { passive: false, supplementary: false, llm: false },
			sweep_x_ads_repository: { passive: true, supplementary: true, llm: false },
			lookup_x_ads_for_case: { passive: true, supplementary: true, llm: false },
			nrd_ns_lookup_batch: { passive: true, supplementary: true, llm: false },
		});

		expect(isLlmJobType("analyze_email")).toBe(true);
		expect(isLlmJobType("classify_provider_reply")).toBe(true);
		expect(isLlmJobType("check_site_liveness")).toBe(false);

		const unknownErr = new ProviderSubmissionUnknownExternalStateError("timed out after POST");
		expect(unknownErr.name).toBe("ProviderSubmissionUnknownExternalStateError");
		expect(unknownErr.retryable).toBe(false);
		expect(unknownErr.unknownExternalState).toBe(true);
		expect(isNonRetryableError(unknownErr)).toBe(true);
		expect(isNonRetryableError(Object.assign(new Error("permanent"), { retryable: false }))).toBe(true);
		expect(isNonRetryableError(Object.assign(new Error("retry"), { retryable: true }))).toBe(false);
		expect(isNonRetryableError(new Error("transient 503"))).toBe(false);
		expect(isNonRetryableError(null)).toBe(false);
		expect(isNonRetryableError("string-err")).toBe(false);
	});

	test("dispatches <= 43,200s jobs to priority/bulk/visit queues and defers > 43,200s or missing bindings in D1", async () => {
		const prioritySend = vi.fn(async () => undefined);
		const bulkSend = vi.fn(async () => undefined);
		const visitSend = vi.fn(async () => undefined);
		const env = {
			PRIORITY_QUEUE: { send: prioritySend },
			BULK_QUEUE: { send: bulkSend },
			VISIT_QUEUE: { send: visitSend },
		} as unknown as CloudflareEnv;

		const makeRepo = (overrides: Partial<Job> = {}) => {
			const enqueue = vi.fn(async (input: { jobType: Job["jobType"]; nextAttemptAt?: Date }) => ({
				id: 9001n,
				jobType: input.jobType,
				reportId: overrides.reportId ?? null,
				routeId: overrides.routeId ?? null,
				nextAttemptAt: input.nextAttemptAt ?? new Date(),
			})) as unknown as AbuseRepo["enqueueJob"];
			return { repo: { enqueueJob: enqueue } as unknown as AbuseRepo, enqueue };
		};

		// Exact 43,200s boundary dispatches to PRIORITY_QUEUE with { delaySeconds: 43200 }
		const now = new Date("2026-12-26T00:00:00.000Z");
		const { repo: repo1, enqueue: enqueue1 } = makeRepo({ reportId: 101n, routeId: 202n });
		const resBoundary = await enqueueJob(env, repo1, {
			jobType: "send_email",
			dedupeKey: "k1",
			delaySeconds: 43_200.9,
			submissionId: 303n,
			now,
		});
		expect(resBoundary.dispatched).toBe(true);
		expect(resBoundary.deferredInD1).toBe(false);
		expect(resBoundary.tier).toBe("priority");
		expect(enqueue1).toHaveBeenCalledWith(
			expect.objectContaining({
				nextAttemptAt: new Date(now.getTime() + 43_200 * 1000),
				now,
			}),
		);
		expect(prioritySend).toHaveBeenCalledWith(
			{ jobId: "9001", jobType: "send_email", tier: "priority", reportId: "101", routeId: "202", submissionId: "303" },
			{ delaySeconds: 43_200 },
		);

		// 43,201s defers strictly in D1 (0 queue.send calls)
		prioritySend.mockClear();
		const { repo: repo2 } = makeRepo();
		const resDeferred = await enqueueJob(env, repo2, {
			jobType: "send_email",
			dedupeKey: "k2",
			delaySeconds: 43_201,
			now,
		});
		expect(resDeferred.dispatched).toBe(false);
		expect(resDeferred.deferredInD1).toBe(true);
		expect(prioritySend).not.toHaveBeenCalled();

		// Negative delay clamps to 0 (no delaySeconds option) and routes bulk & visit tiers
		const { repo: repo3 } = makeRepo();
		const resBulk = await enqueueJob(env, repo3, {
			jobType: "nrd_ns_lookup_batch",
			dedupeKey: "k3",
			delaySeconds: -10,
			now,
		});
		expect(resBulk.dispatched).toBe(true);
		expect(bulkSend).toHaveBeenCalledWith({ jobId: "9001", jobType: "nrd_ns_lookup_batch", tier: "bulk" }, undefined);

		const { repo: repo4 } = makeRepo();
		const resVisit = await enqueueJob(env, repo4, {
			jobType: "visit_website",
			dedupeKey: "k4",
			delaySeconds: 15,
			now,
		});
		expect(resVisit.dispatched).toBe(true);
		expect(visitSend).toHaveBeenCalledWith(
			{ jobId: "9001", jobType: "visit_website", tier: "visit" },
			{ delaySeconds: 15 },
		);

		// Missing queue bindings return false / deferredInD1: true
		const emptyEnv = {} as unknown as CloudflareEnv;
		expect(await dispatchToTierQueue(emptyEnv, { jobId: "1", jobType: "send_email", tier: "priority" })).toBe(false);
		expect(await dispatchToTierQueue(emptyEnv, { jobId: "1", jobType: "nrd_ns_lookup_batch", tier: "bulk" })).toBe(
			false,
		);
		expect(await dispatchToTierQueue(emptyEnv, { jobId: "1", jobType: "visit_website", tier: "visit" })).toBe(false);
		const resMissingBinding = await enqueueJob(emptyEnv, repo4, {
			jobType: "send_email",
			dedupeKey: "k5",
			now,
		});
		expect(resMissingBinding.dispatched).toBe(false);
		expect(resMissingBinding.deferredInD1).toBe(true);
	});
});
