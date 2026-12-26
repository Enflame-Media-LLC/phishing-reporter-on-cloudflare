import { describe, expect, test } from "vitest";
import { chunkArray, DEFAULT_D1_CHUNK_SIZE, splitSqlStatements } from "./util";
import {
	decodeSafeInteger,
	decodeSnowflakeId,
	decodeTimestamp,
	encodeSafeInteger,
	encodeSnowflakeId,
	encodeTimestamp,
} from "./types";

describe("packages/db D1 column codecs and chunking", () => {
	test("encodeSnowflakeId / decodeSnowflakeId preserve 64-bit Snowflake IDs above Number.MAX_SAFE_INTEGER", () => {
		const id = 720575940379279361n;
		expect(encodeSnowflakeId(id)).toBe("720575940379279361");
		expect(decodeSnowflakeId("720575940379279361")).toBe(720575940379279361n);
		expect(encodeSnowflakeId(0n)).toBe("0");
		expect(decodeSnowflakeId("0")).toBe(0n);
		expect(encodeSnowflakeId(9223372036854775807n)).toBe("9223372036854775807");
		expect(decodeSnowflakeId("9223372036854775807")).toBe(9223372036854775807n);
	});

	test("encodeSnowflakeId / decodeSnowflakeId reject invalid values", () => {
		expect(() => encodeSnowflakeId(-1n)).toThrow(RangeError);
		expect(() => encodeSnowflakeId(9223372036854775808n)).toThrow(RangeError);
		expect(() => decodeSnowflakeId("")).toThrow(RangeError);
		expect(() => decodeSnowflakeId("-5")).toThrow(RangeError);
		expect(() => decodeSnowflakeId("9223372036854775808")).toThrow(RangeError);
		expect(() => decodeSnowflakeId("abc")).toThrow(RangeError);
	});

	test("encodeSafeInteger / decodeSafeInteger accept safe integers and reject unsafe values", () => {
		expect(encodeSafeInteger(0)).toBe(0);
		expect(encodeSafeInteger(42)).toBe(42);
		expect(encodeSafeInteger(-99)).toBe(-99);
		expect(decodeSafeInteger(0)).toBe(0);
		expect(decodeSafeInteger(Number.MAX_SAFE_INTEGER)).toBe(Number.MAX_SAFE_INTEGER);
		expect(decodeSafeInteger(Number.MIN_SAFE_INTEGER)).toBe(Number.MIN_SAFE_INTEGER);

		expect(() => encodeSafeInteger(1.5)).toThrow(RangeError);
		expect(() => encodeSafeInteger(Number.NaN)).toThrow(RangeError);
		expect(() => encodeSafeInteger(Number.POSITIVE_INFINITY)).toThrow(RangeError);
		expect(() => encodeSafeInteger(Number.MAX_SAFE_INTEGER + 1)).toThrow(RangeError);
		expect(() => decodeSafeInteger(1.5)).toThrow(RangeError);
		expect(() => decodeSafeInteger(Number.NaN)).toThrow(RangeError);
		expect(() => decodeSafeInteger(Number.MAX_SAFE_INTEGER + 1)).toThrow(RangeError);
	});

	test("encodeTimestamp / decodeTimestamp round-trip Date <-> epoch ms safely", () => {
		const now = new Date("2026-12-25T20:00:00.123Z");
		const ms = encodeTimestamp(now);
		expect(ms).toBe(now.getTime());
		expect(decodeTimestamp(ms).getTime()).toBe(now.getTime());
		expect(decodeTimestamp(0).getTime()).toBe(0);

		expect(() => encodeTimestamp(new Date("invalid"))).toThrow(RangeError);
		expect(() => decodeTimestamp(Number.NaN)).toThrow(RangeError);
		expect(() => decodeTimestamp(1.5)).toThrow(RangeError);
	});

	test("chunkArray splits arrays into bounded D1 bind-safe chunks", () => {
		expect(DEFAULT_D1_CHUNK_SIZE).toBe(50);
		expect(chunkArray([])).toEqual([]);
		expect(chunkArray([1, 2, 3], 2)).toEqual([[1, 2], [3]]);
		expect(chunkArray([1, 2, 3, 4], 2)).toEqual([
			[1, 2],
			[3, 4],
		]);

		const items = Array.from({ length: 120 }, (_, i) => i);
		const chunks = chunkArray(items);
		expect(chunks.map((c) => c.length)).toEqual([50, 50, 20]);
		expect(chunks.flat()).toEqual(items);

		expect(() => chunkArray([1, 2], 0)).toThrow(RangeError);
		expect(() => chunkArray([1, 2], -5)).toThrow(RangeError);
		expect(() => chunkArray([1, 2], 1.5)).toThrow(RangeError);
	});

	test("splitSqlStatements strips SQL line comments and empty statements", () => {
		const sql = [
			"-- leading comment",
			"  -- indented comment",
			"CREATE TABLE a (id TEXT PRIMARY KEY);",
			"--> statement-breakpoint",
			"CREATE INDEX a_idx ON a (id);",
			"   ",
		].join("\r\n");
		expect(splitSqlStatements(sql)).toEqual(["CREATE TABLE a (id TEXT PRIMARY KEY)", "CREATE INDEX a_idx ON a (id)"]);
		expect(splitSqlStatements("")).toEqual([]);
	});
});
