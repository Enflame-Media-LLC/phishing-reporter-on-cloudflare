import { Snowflake } from "@sapphire/snowflake";

/** Canonical Snowflake epoch matching legacy `src/lib/db/ids.ts`. */
export const SNOWFLAKE_EPOCH = new Date("2024-01-01T00:00:00.000Z");

/** Maximum signed 64-bit integer supported by SQLite / D1 TEXT Snowflake IDs. */
export const MAX_ID = 2n ** 63n - 1n;

const snowflake = new Snowflake(SNOWFLAKE_EPOCH);

export function generateId(): bigint {
	return snowflake.generate();
}

export function generateIdString(): string {
	return generateId().toString();
}

/** Whether `value` is a valid canonical decimal Snowflake ID within `[0, 2^63 - 1]`. */
export function isId(value: string): boolean {
	return /^\d{1,19}$/.test(value) && BigInt(value) <= MAX_ID;
}

/** Parse a Snowflake decimal string safely; returns `undefined` on malformed or out-of-range input. */
export function parseId(value: string): bigint | undefined {
	return isId(value) ? BigInt(value) : undefined;
}

/** Normalize one ID or a readonly list of IDs into a mutable `bigint[]`. */
export function idList(ids: bigint | readonly bigint[]): bigint[] {
	return typeof ids === "bigint" ? [ids] : [...ids];
}
