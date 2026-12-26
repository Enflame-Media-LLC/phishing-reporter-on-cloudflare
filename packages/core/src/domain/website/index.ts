import { getDomain } from "tldts";
import { isIp } from "../../security/ip";

/** Derives the canonical site-group key (registrable domain or literal IP) for a submitted website URL. */
export function deriveSiteGroup(rawUrl: string): string {
	const parsed = new URL(rawUrl.includes("://") ? rawUrl : `https://${rawUrl}`);
	const hostname = parsed.hostname
		.toLowerCase()
		.replace(/^\[|\]$/g, "")
		.replace(/\.$/, "");
	if (isIp(hostname) !== 0) {
		return hostname;
	}
	return getDomain(hostname) ?? hostname;
}
