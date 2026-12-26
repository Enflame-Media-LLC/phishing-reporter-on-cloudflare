const X_PIXEL_INIT_RE = /twq\s*\(\s*["']init["']\s*,\s*["']([a-z0-9]{4,16})["']\s*\)/gi;

export function extractXAdPixelIds(scriptSource: string): string[] {
	const found = new Set<string>();
	for (const match of scriptSource.matchAll(X_PIXEL_INIT_RE)) {
		const id = match[1]?.toLowerCase();
		if (id) found.add(`x-pixel:${id}`);
	}
	return Array.from(found);
}
