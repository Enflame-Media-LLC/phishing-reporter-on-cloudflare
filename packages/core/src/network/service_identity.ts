import {
	DEFAULT_INTAKE_ADDRESS,
	DEFAULT_MAIL_FROM,
	DEFAULT_MAIL_RETURN_PATH,
	DEFAULT_REPLY_DOMAIN,
	DEFAULT_SITE_URL,
} from "@phishing/shared";
import { envString, type EnvRecord } from "../config/env";

export interface ServiceIdentity {
	siteUrl: string;
	host: string;
	mailFrom: string;
	mailReturnPath: string;
	replyDomain: string;
	intakeAddress: string;
	userAgent: string;
}

export function serviceIdentity(env: EnvRecord): ServiceIdentity {
	const siteUrl = envString(env, "SITE_URL", DEFAULT_SITE_URL).replace(/\/+$/, "");
	let host = "spamreport.enflamemedia.com";
	try {
		host = new URL(siteUrl).hostname.toLowerCase();
	} catch {
		host = "spamreport.enflamemedia.com";
	}
	const mailFrom = envString(env, "MAIL_FROM", DEFAULT_MAIL_FROM);
	const mailReturnPath = envString(env, "MAIL_RETURN_PATH", DEFAULT_MAIL_RETURN_PATH);
	const replyDomain = envString(env, "REPLY_DOMAIN", DEFAULT_REPLY_DOMAIN).toLowerCase();
	const intakeAddress = envString(env, "INTAKE_ADDRESS", DEFAULT_INTAKE_ADDRESS);
	const userAgent = `PhishingSupportBot/2.0 (+${siteUrl})`;

	return {
		siteUrl,
		host,
		mailFrom,
		mailReturnPath,
		replyDomain,
		intakeAddress,
		userAgent,
	};
}

/**
 * Returns the set of domains owned by this service (always including `spamreport.enflamemedia.com`,
 * the configured `SITE_URL` host, `REPLY_DOMAIN`, plus any comma-separated `OWN_SERVICE_DOMAINS`).
 */
export function ownServiceDomains(env: EnvRecord): string[] {
	const identity = serviceIdentity(env);
	const domains = new Set<string>(["spamreport.enflamemedia.com", identity.host, identity.replyDomain]);
	const extra = envString(env, "OWN_SERVICE_DOMAINS");
	if (extra) {
		for (const item of extra.split(",")) {
			const clean = item
				.trim()
				.toLowerCase()
				.replace(/^\.+|\.+$/g, "");
			if (clean) domains.add(clean);
		}
	}
	return Array.from(domains);
}

/** Returns `true` if `hostname` matches or is a subdomain of any protected own-service domain. */
export function isOwnServiceHost(hostname: string, env: EnvRecord): boolean {
	const clean = hostname.trim().toLowerCase().replace(/\.$/, "");
	if (!clean) return false;
	for (const protectedDomain of ownServiceDomains(env)) {
		if (clean === protectedDomain || clean.endsWith(`.${protectedDomain}`)) {
			return true;
		}
	}
	return false;
}

/** Returns `true` if `url` targets an own-service host (blocking self-targeting SSRF and report loops). */
export function isOwnServiceUrl(url: string, env: EnvRecord): boolean {
	try {
		const parsed = new URL(url);
		return isOwnServiceHost(parsed.hostname, env);
	} catch {
		return false;
	}
}
