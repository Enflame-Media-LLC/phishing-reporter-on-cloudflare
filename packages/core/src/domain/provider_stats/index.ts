export interface ProviderReportObservation {
	provider: string;
	takenDown: boolean;
	hoursToTakedown?: number;
}

export interface ProviderStatSummary {
	provider: string;
	totalReports: number;
	takenDownCount: number;
	takedownRate: number;
	medianHoursToTakedown: number | null;
}

export function computeProviderStats(observations: readonly ProviderReportObservation[]): ProviderStatSummary[] {
	const grouped = new Map<string, { total: number; down: number; hours: number[] }>();
	for (const obs of observations) {
		const bucket = grouped.get(obs.provider) ?? { total: 0, down: 0, hours: [] };
		bucket.total++;
		if (obs.takenDown) {
			bucket.down++;
			if (typeof obs.hoursToTakedown === "number" && Number.isFinite(obs.hoursToTakedown)) {
				bucket.hours.push(obs.hoursToTakedown);
			}
		}
		grouped.set(obs.provider, bucket);
	}

	return Array.from(grouped.entries())
		.sort(([a], [b]) => a.localeCompare(b))
		.map(([provider, bucket]) => {
			const sortedHours = bucket.hours.slice().sort((a, b) => a - b);
			const mid = Math.floor(sortedHours.length / 2);
			const median =
				sortedHours.length === 0
					? null
					: sortedHours.length % 2 === 1
						? sortedHours[mid]!
						: (sortedHours[mid - 1]! + sortedHours[mid]!) / 2;
			return {
				provider,
				totalReports: bucket.total,
				takenDownCount: bucket.down,
				takedownRate: bucket.total > 0 ? bucket.down / bucket.total : 0,
				medianHoursToTakedown: median,
			};
		});
}
