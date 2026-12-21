import { chmodSync, existsSync, mkdirSync, renameSync } from "node:fs";
import path from "node:path";
import { paths } from "../constants";

const createDirectoryIfNotExist = (dirPath: string) => {
	if (!existsSync(dirPath)) {
		mkdirSync(dirPath, { recursive: true });
		console.log(`Directory created: ${dirPath}`);
	}
};

/**
 * Atomically rename legacy `<BASE_PATH>/traefik` -> `<BASE_PATH>/haproxy` before
 * creating an empty `haproxy/` directory (e.g. when upgrading via in-panel Update Server).
 * Because rename(2) preserves directory and file inodes on the same filesystem, any
 * already-running legacy proxy container keeps observing all dynamic route edits live
 * without split-brain or downtime until it is recreated with the new mount paths.
 */
const migrateLegacyProxyDir = (basePath: string, mainProxyPath: string) => {
	const legacyDir = path.join(basePath, "traefik");
	if (
		path.resolve(mainProxyPath) !== path.resolve(path.join(basePath, "haproxy"))
	) {
		return;
	}
	if (existsSync(legacyDir) && !existsSync(mainProxyPath)) {
		renameSync(legacyDir, mainProxyPath);
		console.log(`Migrated legacy proxy directory: ${legacyDir} -> ${mainProxyPath}`);
	}
	const legacyConfig = path.join(mainProxyPath, "traefik.yml");
	const nextConfig = path.join(mainProxyPath, "haproxy.yml");
	if (existsSync(legacyConfig) && !existsSync(nextConfig)) {
		renameSync(legacyConfig, nextConfig);
		console.log(`Renamed legacy proxy config: ${legacyConfig} -> ${nextConfig}`);
	}
};

export const setupDirectories = () => {
	const {
		APPLICATIONS_PATH,
		BASE_PATH,
		CERTIFICATES_PATH,
		DYNAMIC_TRAEFIK_PATH,
		LOGS_PATH,
		MAIN_TRAEFIK_PATH,
		MONITORING_PATH,
		SSH_PATH,
		SCHEDULES_PATH,
		VOLUME_BACKUPS_PATH,
	} = paths();
	try {
		migrateLegacyProxyDir(BASE_PATH, MAIN_TRAEFIK_PATH);
	} catch (error) {
		console.log(error, " On legacy proxy migration: ", MAIN_TRAEFIK_PATH);
	}
	const directories = [
		BASE_PATH,
		MAIN_TRAEFIK_PATH,
		DYNAMIC_TRAEFIK_PATH,
		LOGS_PATH,
		APPLICATIONS_PATH,
		SSH_PATH,
		CERTIFICATES_PATH,
		MONITORING_PATH,
		SCHEDULES_PATH,
		VOLUME_BACKUPS_PATH,
	];

	for (const dir of directories) {
		try {
			createDirectoryIfNotExist(dir);
			if (dir === SSH_PATH) {
				chmodSync(SSH_PATH, "700");
			}
		} catch (error) {
			console.log(error, " On path: ", dir);
		}
	}
};
