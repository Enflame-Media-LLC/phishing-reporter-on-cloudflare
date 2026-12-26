import { describe, expect, test } from "vitest";
import {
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

		expect(isLlmJobType("analyze_email")).toBe(true);
		expect(isLlmJobType("classify_provider_reply")).toBe(true);
		expect(isLlmJobType("check_site_liveness")).toBe(false);

		const unknownErr = new ProviderSubmissionUnknownExternalStateError("timed out after POST");
		expect(isNonRetryableError(unknownErr)).toBe(true);
		expect(isNonRetryableError(Object.assign(new Error("permanent"), { retryable: false }))).toBe(true);
		expect(isNonRetryableError(new Error("transient 503"))).toBe(false);
	});
});
