import type { SiteCheckState } from "@phishing/db";

const SUSPENDED_RDAP_RE = /\b(?:client|server)\s*hold\b/i;

export interface LivenessSignals {
	dnsNotFound?: boolean;
	rdapStatuses?: readonly string[];
	cdnBlocked?: boolean;
	hostSuspended?: boolean;
	redirectedToOtherDomain?: boolean;
	httpStatus?: number;
	unreachable?: boolean;
}

export function classifySiteLiveness(signals: LivenessSignals): SiteCheckState {
	if (signals.dnsNotFound) return "domain_gone";
	if (signals.rdapStatuses?.some((status) => SUSPENDED_RDAP_RE.test(status))) {
		return "domain_suspended";
	}
	if (signals.cdnBlocked) return "cdn_blocked";
	if (signals.hostSuspended) return "host_suspended";
	if (signals.redirectedToOtherDomain) return "redirected";
	if (signals.unreachable) return "unreachable";
	return "online";
}
