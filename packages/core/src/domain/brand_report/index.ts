export function matchBrandOwnerDomain(
	hostname: string,
	officialDomains: readonly string[],
	domainPattern?: string | null,
): boolean {
	const clean = hostname.trim().toLowerCase().replace(/\.$/, "");
	if (!clean) return false;
	for (const domain of officialDomains) {
		const norm = domain.trim().toLowerCase().replace(/\.$/, "");
		if (clean === norm || clean.endsWith(`.${norm}`)) {
			return true;
		}
	}
	if (domainPattern) {
		try {
			return new RegExp(domainPattern, "i").test(clean);
		} catch {
			return false;
		}
	}
	return false;
}
