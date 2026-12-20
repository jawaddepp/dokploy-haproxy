import { and, eq } from "drizzle-orm";
import { drizzle, type PostgresJsDatabase } from "drizzle-orm/postgres-js";
import postgres from "postgres";
import { dbUrl } from "./constants";
import * as schema from "./schema";

export * from "./schema";
export { and, eq };

type Database = PostgresJsDatabase<typeof schema>;

// Este módulo se evalúa varias veces por proceso (copias duplicadas por
// esbuild y los chunks de Next); el cache en globalThis garantiza un solo
// pool de conexiones por proceso.
const globalForDb = globalThis as unknown as {
	db?: Database;
	sql?: ReturnType<typeof postgres>;
};

if (!globalForDb.db) {
	const maxPool = Number.parseInt(process.env.DB_POOL_MAX ?? "", 10);
	const sql = postgres(dbUrl, {
		max: Number.isFinite(maxPool) && maxPool > 0 ? maxPool : 20,
		idle_timeout: 20,
		connect_timeout: 10,
	});
	globalForDb.sql = sql;
	globalForDb.db = drizzle(sql, {
		schema,
	});
}

export const db: Database = globalForDb.db;

export const closeDb = async (timeoutSeconds = 5): Promise<void> => {
	if (globalForDb.sql) {
		await globalForDb.sql.end({ timeout: timeoutSeconds });
	}
};

export { dbUrl };
