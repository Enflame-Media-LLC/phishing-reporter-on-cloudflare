import type { CoreRuntime } from "@phishing/core";
import { buildCanonicalAbuseMail, encodeBase64Lines } from "@phishing/core/mail";
import { JOB_POLICY, ProviderSubmissionUnknownExternalStateError } from "@phishing/core/queues";
import { abuseProviderRoutes, type Job } from "@phishing/db";
import type { CloudflareEnv } from "@phishing/shared";
import { eq } from "drizzle-orm";

export async function executePriorityJob(job: Job, runtime: CoreRuntime, env: CloudflareEnv): Promise<void> {
	const policy = JOB_POLICY[job.jobType];

	// Delegate long-running jobs idempotently (`id: job.id`) to Cloudflare Workflows.
	if (policy.workflow === "PROVIDER_PORTAL_WORKFLOW" && env.PROVIDER_PORTAL_WORKFLOW) {
		await env.PROVIDER_PORTAL_WORKFLOW.create({
			id: `portal-${job.id.toString()}`,
			params: {
				jobId: job.id.toString(),
				jobType: job.jobType,
				reportId: job.reportId?.toString() ?? null,
				routeId: job.routeId?.toString() ?? null,
			},
		});
		return;
	}
	if (policy.workflow === "INVESTIGATION_WORKFLOW" && env.INVESTIGATION_WORKFLOW) {
		await env.INVESTIGATION_WORKFLOW.create({
			id: `inv-${job.id.toString()}`,
			params: {
				jobId: job.id.toString(),
				jobType: job.jobType,
				reportId: job.reportId?.toString() ?? null,
			},
		});
		return;
	}

	if (job.jobType === "send_email" && job.routeId && env.EMAIL_WORKER?.sendAbuseMail) {
		const [route] = await runtime.db
			.select()
			.from(abuseProviderRoutes)
			.where(eq(abuseProviderRoutes.id, job.routeId))
			.limit(1);
		if (!route?.verifiedEmail) return;

		const snapshot = (route.resolutionSnapshot ?? {}) as { draftSubject?: string; draftBody?: string };
		const built = buildCanonicalAbuseMail({
			from: env.MAIL_FROM,
			to: [route.verifiedEmail],
			replyDomain: env.REPLY_DOMAIN,
			subject:
				snapshot.draftSubject ?? `[Phishing Support] Abuse Report #${job.reportId?.toString() ?? job.id.toString()}`,
			textBody: snapshot.draftBody ?? "Please investigate this phishing report.",
		});

		const res = await env.EMAIL_WORKER.sendAbuseMail({
			from: built.from,
			to: built.to,
			replyTo: built.replyTo,
			rawMimeBase64: encodeBase64Lines(built.rawBytes),
			messageId: built.messageId,
		});

		if (!res.ok) {
			if (res.kind === "unknown") {
				throw new ProviderSubmissionUnknownExternalStateError(res.detail);
			}
			const err = new Error(res.detail);
			if (res.kind === "permanent") {
				Object.assign(err, { retryable: false });
			}
			throw err;
		}

		await runtime.repos.abuse.transitionRouteStatus({
			routeId: route.id,
			fromStatuses: ["queued", "running"],
			toStatus: "submitted",
		});
		return;
	}

	if (job.reportId) {
		await runtime.repos.abuse.appendEvent({
			reportId: job.reportId,
			routeId: job.routeId ?? undefined,
			jobId: job.id,
			eventType: `job.${job.jobType}.executed`,
			data: { tier: "priority" },
		});
	}
}
