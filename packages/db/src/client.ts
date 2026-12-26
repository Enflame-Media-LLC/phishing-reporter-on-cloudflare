import { type DrizzleD1Database, drizzle } from "drizzle-orm/d1";
import * as schema from "./schema";

export type D1Db = DrizzleD1Database<typeof schema>;

export function createD1Db(d1: D1Database): D1Db {
	return drizzle(d1, { schema });
}
