import type { ReportedAs } from "@phishing/db";

export interface SiteAssessmentSummary {
	finding: "phishing" | "malware" | "benign" | "inconclusive" | "deceptive_funnel";
}

export function summarizeVerdict(assessments: readonly SiteAssessmentSummary[]): ReportedAs | undefined {
	let hasPhishing = false;
	let hasMalware = false;
	let hasFunnel = false;
	for (const item of assessments) {
		if (item.finding === "phishing") hasPhishing = true;
		else if (item.finding === "malware") hasMalware = true;
		else if (item.finding === "deceptive_funnel") hasFunnel = true;
	}
	if (hasPhishing && hasMalware) return "phishing_and_malware";
	if (hasPhishing) return "phishing";
	if (hasMalware) return "malware";
	if (hasFunnel) return "deceptive_funnel";
	return undefined;
}
