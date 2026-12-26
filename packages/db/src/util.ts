/**
 * Cloudflare D1 enforces a 100 bind-parameter limit per SQL statement.
 * Chunking `inArray(...)` queries to 50 items leaves headroom for other bound columns.
 */
export const DEFAULT_D1_CHUNK_SIZE = 50;

export function chunkArray<T>(items: readonly T[], chunkSize: number = DEFAULT_D1_CHUNK_SIZE): T[][] {
	if (!Number.isInteger(chunkSize) || chunkSize < 1) {
		throw new RangeError(`chunkSize must be a positive integer, received: ${chunkSize}`);
	}
	if (items.length === 0) return [];
	const chunks: T[][] = [];
	for (let i = 0; i < items.length; i += chunkSize) {
		chunks.push(items.slice(i, i + chunkSize));
	}
	return chunks;
}

/**
 * Splits a Drizzle/D1 SQL migration file into individual executable statements,
 * respecting `--` line comments and Drizzle's `--> statement-breakpoint` markers.
 */
export function splitSqlStatements(sqlText: string): string[] {
	const cleaned = sqlText
		.split(/\r?\n/)
		.filter((line) => !line.trimStart().startsWith("--"))
		.join("\n");

	return cleaned
		.split(";")
		.map((stmt) => stmt.trim())
		.filter((stmt) => stmt.length > 0);
}
