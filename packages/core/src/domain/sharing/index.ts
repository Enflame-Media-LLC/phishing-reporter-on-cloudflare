export interface MispEventRef {
	uuid: string;
	info: string;
	timestamp: number;
}

export function buildMispFeedManifest(
	events: readonly MispEventRef[],
): Record<string, { info: string; timestamp: number }> {
	const manifest: Record<string, { info: string; timestamp: number }> = {};
	for (const event of events) {
		manifest[event.uuid] = {
			info: event.info,
			timestamp: event.timestamp,
		};
	}
	return manifest;
}

export function formatCsvThreatRow(fields: readonly string[]): string {
	return fields
		.map((value) => {
			if (value.includes(",") || value.includes('"') || value.includes("\n") || value.includes("\r")) {
				return `"${value.replace(/"/g, '""')}"`;
			}
			return value;
		})
		.join(",");
}
