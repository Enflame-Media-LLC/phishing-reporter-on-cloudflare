import { WorkflowEntrypoint, type WorkflowEvent, type WorkflowStep } from "cloudflare:workers";
import { runWithCoreRuntime } from "@phishing/core";
import { buildCanonicalAbuseMail, encodeBase64Lines } from "@phishing/core/mail";
import { abuseProviderRoutes } from "@phishing/db";
import { type CloudflareEnv, parseId } from "@phishing/shared";
import { eq } from "drizzle-orm";
import { buildJobsCoreRuntime } from "../runtime";
import { assertCompactStepState } from "./callback";

export interface FollowUpWorkflowParams {
	jobId: string;
	reportId: string | null;
	routeId: string | null;
	autoSend?: boolean;
}

export async function runFollowUpWorkflow(
	event: Pick<WorkflowEvent<FollowUpWorkflowParams>, "instanceId" | "timestamp" | "payload">,
	step: WorkflowStep,
	env: CloudflareEnv,
): Promise<{ status: string }> {
	const { reportId, routeId, autoSend = false } = event.payload;

	const prep = await step.do("prepare-followup", async () => {
		const runtime = buildJobsCoreRuntime(env);
		return runWithCoreRuntime(runtime, async () => {
			const parsedRouteId = routeId ? parseId(routeId) : undefined;
			if (parsedRouteId === undefined) return { recipient: null as string | null, providerName: "Provider" };
			const [route] = await runtime.db
				.select()
				.from(abuseProviderRoutes)
				.where(eq(abuseProviderRoutes.id, parsedRouteId))
				.limit(1);
			return assertCompactStepState("prepare-followup", {
				recipient: route?.verifiedEmail ?? null,
				providerName: route?.providerDisplayName ?? "Provider",
			});
		});
	});

	if (!prep.recipient) return { status: "no_recipient" };

	const sent = await step.do("dispatch-or-draft-followup", async () => {
		const runtime = buildJobsCoreRuntime(env);
		return runWithCoreRuntime(runtime, async () => {
			const built = buildCanonicalAbuseMail({
				from: env.MAIL_FROM,
				to: [prep.recipient!],
				replyDomain: env.REPLY_DOMAIN,
				subject: `[Phishing Support] Follow-up on Abuse Report #${reportId ?? "unknown"}`,
				textBody: `Following up with ${prep.providerName} regarding our active phishing report.`,
			});

			if (autoSend && env.EMAIL_WORKER?.sendAbuseMail) {
				const res = await env.EMAIL_WORKER.sendAbuseMail({
					from: built.from,
					to: built.to,
					replyTo: built.replyTo,
					rawMimeBase64: encodeBase64Lines(built.rawBytes),
					messageId: built.messageId,
				});
				return assertCompactStepState("dispatch-or-draft-followup", { status: res.ok ? "sent" : res.kind });
			}

			if (reportId) {
				const parsedReportId = parseId(reportId);
				if (parsedReportId !== undefined) {
					await runtime.repos.abuse.appendEvent({
						reportId: parsedReportId,
						routeId: routeId ? parseId(routeId) : undefined,
						eventType: "followup.drafted",
						data: { recipient: prep.recipient, messageId: built.messageId },
					});
				}
			}
			return assertCompactStepState("dispatch-or-draft-followup", { status: "drafted" });
		});
	});

	return sent;
}

export class FollowUpWorkflow extends WorkflowEntrypoint<CloudflareEnv, FollowUpWorkflowParams> {
	override async run(event: WorkflowEvent<FollowUpWorkflowParams>, step: WorkflowStep): Promise<void> {
		await runFollowUpWorkflow(event, step, this.env);
	}
}
