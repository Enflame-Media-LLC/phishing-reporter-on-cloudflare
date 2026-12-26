import { readdirSync, readFileSync, statSync } from "node:fs";
import { join, resolve } from "node:path";
import { describe, expect, test } from "vitest";
import { buildAbuseTargetSummary } from "./domain/abuse";
import { summarizeVerdict } from "./domain/analysis";
import { matchBrandOwnerDomain } from "./domain/brand_report";
import { CAMPAIGN_RULES_VERSION, normalizeCampaignIndicator } from "./domain/campaign";
import { redactBackendSecrets } from "./domain/exfiltration";
import { planInvestigationSteps } from "./domain/investigation";
import { classifySiteLiveness } from "./domain/liveness";
import { computeProviderStats } from "./domain/provider_stats";
import { buildMispFeedManifest, formatCsvThreatRow } from "./domain/sharing";
import { deriveSiteGroup } from "./domain/website";
import { extractXAdPixelIds } from "./domain/x_ads";
import { isOwnServiceHost, isOwnServiceUrl, ownServiceDomains, serviceIdentity } from "./network/service_identity";

function walkTsFiles(dir: string): string[] {
	const out: string[] = [];
	for (const entry of readdirSync(dir)) {
		const full = join(dir, entry);
		const stat = statSync(full);
		if (stat.isDirectory()) {
			out.push(...walkTsFiles(full));
		} else if (entry.endsWith(".ts") && !entry.endsWith(".test.ts") && !entry.endsWith(".vitest.ts")) {
			out.push(full);
		}
	}
	return out;
}

describe("Service Identity & Self-Target SSRF Protection (PSH-25)", () => {
	test("defaults to spamreport.enflamemedia.com and supports optional OWN_SERVICE_DOMAINS", () => {
		const id = serviceIdentity({});
		expect(id.siteUrl).toBe("https://spamreport.enflamemedia.com");
		expect(id.host).toBe("spamreport.enflamemedia.com");
		expect(id.mailFrom).toBe("support@spamreport.enflamemedia.com");
		expect(id.replyDomain).toBe("spamreport.enflamemedia.com");
		expect(id.intakeAddress).toBe("report@spamreport.enflamemedia.com");
		expect(id.userAgent).toContain("spamreport.enflamemedia.com");

		expect(ownServiceDomains({})).toContain("spamreport.enflamemedia.com");
		expect(serviceIdentity({ SITE_URL: "https://custom.example///" }).siteUrl).toBe("https://custom.example");
		expect(serviceIdentity({ SITE_URL: "not-a-valid-url" }).host).toBe("spamreport.enflamemedia.com");
		expect(isOwnServiceHost("spamreport.enflamemedia.com.", {})).toBe(true);
		expect(isOwnServiceHost("api.spamreport.enflamemedia.com", {})).toBe(true);
		expect(isOwnServiceHost("evil-spamreport.enflamemedia.com", {})).toBe(false);
		expect(isOwnServiceHost("   ", {})).toBe(false);
		expect(
			isOwnServiceHost("enflamemedia.com", { OWN_SERVICE_DOMAINS: " .enflamemedia.com. , , other.example " }),
		).toBe(true);
		expect(isOwnServiceHost("sub.other.example", { OWN_SERVICE_DOMAINS: "enflamemedia.com, other.example" })).toBe(
			true,
		);
		expect(isOwnServiceUrl("https://spamreport.enflamemedia.com/submissions/1", {})).toBe(true);
		expect(isOwnServiceUrl("https://evil.example/login", {})).toBe(false);
		expect(isOwnServiceUrl("not a url", {})).toBe(false);
	});
});

describe("Portable Domain Service Subpaths & Zero Forbidden Runtime Imports (PSH-25)", () => {
	test("all 11 domain service subpaths execute cleanly without Node/Bun runtime dependencies", () => {
		expect(buildAbuseTargetSummary("https://evil.example/login", "phishing")).toMatchObject({
			normalizedTarget: "evil.example",
			targetType: "domain",
		});
		expect(summarizeVerdict([{ finding: "phishing" }, { finding: "malware" }])).toBe("phishing_and_malware");
		expect(matchBrandOwnerDomain("sub.acmebank.com", ["acmebank.com"])).toBe(true);
		expect(CAMPAIGN_RULES_VERSION).toBeGreaterThanOrEqual(1);
		expect(normalizeCampaignIndicator("operator_server", "  Host:EVIL.EXAMPLE  ")).toBe("host:evil.example");
		expect(redactBackendSecrets("bot123456:ABC-DEF1234ghIkl-zyx57W2v1u123ew11")).not.toContain("ABC-DEF");
		expect(planInvestigationSteps({ hasForms: true, hasDownloadCommand: true })).toEqual([
			"probe_forms",
			"fetch_payloads",
		]);
		expect(classifySiteLiveness({ dnsNotFound: true })).toBe("domain_gone");
		expect(classifySiteLiveness({ rdapStatuses: ["client hold"] })).toBe("domain_suspended");
		expect(computeProviderStats([{ provider: "cloudflare", takenDown: true, hoursToTakedown: 2 }])[0]).toMatchObject({
			provider: "cloudflare",
			totalReports: 1,
			takenDownCount: 1,
		});
		expect(buildMispFeedManifest([{ uuid: "u1", info: "Wave 1", timestamp: 1700000000 }]).u1?.info).toBe("Wave 1");
		expect(formatCsvThreatRow(["https://evil.example", "phishing", 'quote"test'])).toBe(
			'https://evil.example,phishing,"quote""test"',
		);
		expect(deriveSiteGroup("https://login.evil.co.uk/auth")).toBe("evil.co.uk");
		expect(extractXAdPixelIds("twq('init','rlwi9'); twq('track','PageView');")).toEqual(["x-pixel:rlwi9"]);
	});

	test("static import scan guarantees zero forbidden Node/Bun/native imports in packages/core/src", () => {
		const coreSrcDir = resolve(import.meta.dirname);
		const files = walkTsFiles(coreSrcDir);
		expect(files.length).toBeGreaterThan(15);

		const forbiddenPatterns = [
			/(?:from|import\s*\(|require\s*\()\s*["']bun:sqlite["']/,
			/(?:from|import\s*\(|require\s*\()\s*["']node:fs(?:\/promises)?["']/,
			/(?:from|import\s*\(|require\s*\()\s*["']node:dns(?:\/promises)?["']/,
			/(?:from|import\s*\(|require\s*\()\s*["']node:net["']/,
			/(?:from|import\s*\(|require\s*\()\s*["']sharp["']/,
			/(?:from|import\s*\(|require\s*\()\s*["']nodemailer["']/,
			/(?:from|import\s*\(|require\s*\()\s*["']imapflow["']/,
			/\bprocess\.env\b/,
		];

		for (const file of files) {
			const contents = readFileSync(file, "utf8");
			// Skip Stryker's runtime-injected mutation sandbox wrapper (which references process.env internally).
			if (contents.startsWith("// @ts-nocheck\nfunction stryNS_")) continue;
			for (const pattern of forbiddenPatterns) {
				expect(contents, `Forbidden pattern ${pattern} found in ${file}`).not.toMatch(pattern);
			}
		}
	});
});
