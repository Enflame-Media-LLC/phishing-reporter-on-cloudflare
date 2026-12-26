import type { AbuseTargetType } from "@phishing/db";
import { isIp } from "../../security/ip";

export interface AbuseTargetSummary {
	originalInput: string;
	normalizedTarget: string;
	targetType: AbuseTargetType;
	allegationCategory: string;
}

export function normalizeAbuseTarget(input: string): { normalizedTarget: string; targetType: AbuseTargetType } {
	const trimmed = input.trim();
	if (isIp(trimmed) !== 0) {
		return { normalizedTarget: trimmed.toLowerCase(), targetType: "ip" };
	}
	try {
		const url = new URL(trimmed.includes("://") ? trimmed : `https://${trimmed}`);
		const host = url.hostname.toLowerCase().replace(/\.$/, "");
		if (isIp(host) !== 0) {
			return { normalizedTarget: host, targetType: "ip" };
		}
		return { normalizedTarget: host, targetType: "domain" };
	} catch {
		return { normalizedTarget: trimmed.toLowerCase(), targetType: "domain" };
	}
}

export function buildAbuseTargetSummary(input: string, allegationCategory: string): AbuseTargetSummary {
	const { normalizedTarget, targetType } = normalizeAbuseTarget(input);
	return {
		originalInput: input,
		normalizedTarget,
		targetType,
		allegationCategory,
	};
}
