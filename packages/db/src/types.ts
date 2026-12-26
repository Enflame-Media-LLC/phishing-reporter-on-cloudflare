import { MAX_ID, parseId } from "@phishing/shared";
import { customType } from "drizzle-orm/sqlite-core";

export function encodeSnowflakeId(value: bigint): string {
	if (value < 0n || value > MAX_ID) {
		throw new RangeError(`Snowflake ID out of valid non-negative signed 64-bit range: ${value.toString()}`);
	}
	return value.toString();
}

export function decodeSnowflakeId(value: string): bigint {
	const parsed = parseId(value);
	if (parsed === undefined) {
		throw new RangeError(`Invalid Snowflake ID stored in D1 TEXT column: "${value}"`);
	}
	return parsed;
}

export function encodeSafeInteger(value: number): number {
	if (!Number.isSafeInteger(value)) {
		throw new RangeError(`Expected a safe integer for D1 INTEGER storage, received: ${value}`);
	}
	return value;
}

export function decodeSafeInteger(value: number): number {
	const num = Number(value);
	if (!Number.isSafeInteger(num)) {
		throw new RangeError(`D1 INTEGER value exceeds JavaScript safe integer range: ${value}`);
	}
	return num;
}

export function encodeTimestamp(value: Date): number {
	const ms = value.getTime();
	if (!Number.isSafeInteger(ms)) {
		throw new RangeError("Expected a valid Date for D1 timestamp storage.");
	}
	return ms;
}

export function decodeTimestamp(value: number): Date {
	const ms = Number(value);
	if (!Number.isSafeInteger(ms)) {
		throw new RangeError(`Invalid D1 timestamp epoch ms value: ${value}`);
	}
	return new Date(ms);
}

/**
 * Stores 64-bit Snowflake IDs as canonical decimal strings in D1 `TEXT` columns
 * so Cloudflare D1's JSON Number serialization never truncates IDs above `2^53 - 1`.
 */
export const d1SnowflakeId = customType<{ data: bigint; driverData: string }>({
	dataType: () => "TEXT",
	fromDriver: decodeSnowflakeId,
	toDriver: encodeSnowflakeId,
});

/** Bounded safe JS integer stored in a D1 `INTEGER` column. */
export const d1Integer = customType<{ data: number; driverData: number }>({
	dataType: () => "INTEGER",
	fromDriver: decodeSafeInteger,
	toDriver: encodeSafeInteger,
});

/** Millisecond epoch timestamp stored in a D1 `INTEGER` column. */
export const d1Timestamp = customType<{ data: Date; driverData: number }>({
	dataType: () => "INTEGER",
	fromDriver: decodeTimestamp,
	toDriver: encodeTimestamp,
});
