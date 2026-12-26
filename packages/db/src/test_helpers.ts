import initialD1MigrationSql from "../migrations/0001_initial_d1.sql?raw";
import { splitSqlStatements } from "./util";

/**
 * Applies the D1 baseline migration statements against a Miniflare/Cloudflare D1 binding.
 * Idempotent when executed once per isolated test database.
 */
export async function applyD1Migrations(d1: D1Database, sqlText: string = initialD1MigrationSql): Promise<void> {
	const statements = splitSqlStatements(sqlText);
	if (statements.length === 0) return;
	await d1.batch(statements.map((stmt) => d1.prepare(stmt)));
}
