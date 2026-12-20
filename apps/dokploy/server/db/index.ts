// Share the single process-wide PostgreSQL connection pool exported by @dokploy/server/db
// so production builds never open duplicate pools against PostgreSQL.
export { and, closeDb, db, dbUrl, eq } from "@dokploy/server/db";
