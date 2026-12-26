export type InvestigationStep = "probe_forms" | "fetch_payloads" | "discover_origin";

export function planInvestigationSteps(signals: {
	hasForms?: boolean;
	hasDownloadCommand?: boolean;
	behindReverseProxy?: boolean;
}): InvestigationStep[] {
	const steps: InvestigationStep[] = [];
	if (signals.hasForms) steps.push("probe_forms");
	if (signals.hasDownloadCommand) steps.push("fetch_payloads");
	if (signals.behindReverseProxy) steps.push("discover_origin");
	return steps;
}
