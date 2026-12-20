import { dbUrl } from "@dokploy/server/db";
import { drizzle } from "drizzle-orm/postgres-js";
import { migrate } from "drizzle-orm/postgres-js/migrator";
import postgres from "postgres";

const sql = postgres(dbUrl, { max: 1 });
const db = drizzle(sql);

try {
	await migrate(db, { migrationsFolder: "drizzle" });
	// Idempotent performance indexes for high-frequency deployment history & audit queries
	// (eliminates sequential scans on large tables without altering upstream Drizzle migration journals).
	await sql.unsafe(`
		CREATE INDEX IF NOT EXISTS "deployment_applicationId_createdAt_idx"
			ON "deployment" ("applicationId", "createdAt" DESC)
			WHERE "applicationId" IS NOT NULL;
		CREATE INDEX IF NOT EXISTS "deployment_composeId_createdAt_idx"
			ON "deployment" ("composeId", "createdAt" DESC)
			WHERE "composeId" IS NOT NULL;
		CREATE INDEX IF NOT EXISTS "deployment_serverId_createdAt_idx"
			ON "deployment" ("serverId", "createdAt" DESC)
			WHERE "serverId" IS NOT NULL;
		CREATE INDEX IF NOT EXISTS "deployment_scheduleId_createdAt_idx"
			ON "deployment" ("scheduleId", "createdAt" DESC)
			WHERE "scheduleId" IS NOT NULL;
		CREATE INDEX IF NOT EXISTS "deployment_previewDeploymentId_createdAt_idx"
			ON "deployment" ("previewDeploymentId", "createdAt" DESC)
			WHERE "previewDeploymentId" IS NOT NULL;
		CREATE INDEX IF NOT EXISTS "auditLog_organizationId_createdAt_id_idx"
			ON "audit_log" ("organization_id", "created_at" DESC, "id" DESC);
	`);
	console.log("Migration complete");
} catch (error) {
	console.error("Migration failed", error);
	process.exitCode = 1;
} finally {
	await sql.end();
}
