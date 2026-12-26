import type { CampaignIndicatorKind } from "@phishing/db";

export const CAMPAIGN_RULES_VERSION = 2;

export function normalizeCampaignIndicator(kind: CampaignIndicatorKind, rawValue: string): string {
	const trimmed = rawValue.trim();
	switch (kind) {
		case "operator_server":
		case "registered_domain":
		case "ad_pixel":
		case "ad_account":
		case "kit_fingerprint":
		case "delivery_command":
		case "origin_ip":
			return trimmed.toLowerCase();
		case "payment_receiver":
			return trimmed.replace(/\s+/g, "");
	}
}
