import fs, { writeFileSync } from "node:fs";
import path from "node:path";
import { paths } from "@dokploy/server/constants";
import type { Domain } from "@dokploy/server/services/domain";
import { quote } from "shell-quote";
import { parse, stringify } from "yaml";
import {
	execAsync,
	execAsyncRemote,
	writeFileRemote,
} from "../process/execAsync";
import type { FileConfig, HttpLoadBalancerService } from "./file-types";

export const createTraefikConfig = (appName: string) => {
	const defaultPort = 3000;
	const serviceURLDefault = `http://${appName}:${defaultPort}`;
	const domainDefault = `Host(\`${appName}.docker.localhost\`)`;
	const config: FileConfig = {
		http: {
			routers: {
				...(process.env.NODE_ENV === "production"
					? {}
					: {
							[`${appName}-router-1`]: {
								rule: domainDefault,
								service: `${appName}-service-1`,
								entryPoints: ["web"],
							},
						}),
			},

			services: {
				...(process.env.NODE_ENV === "production"
					? {}
					: {
							[`${appName}-service-1`]: {
								loadBalancer: {
									servers: [{ url: serviceURLDefault }],
									passHostHeader: true,
								},
							},
						}),
			},
		},
	};
	const yamlStr = stringify(config);
	const { DYNAMIC_TRAEFIK_PATH } = paths();
	fs.mkdirSync(DYNAMIC_TRAEFIK_PATH, { recursive: true });
	writeFileSync(
		path.join(DYNAMIC_TRAEFIK_PATH, `${appName}.yml`),
		yamlStr,
		"utf8",
	);
};

export const removeTraefikConfig = async (
	appName: string,
	serverId?: string | null,
) => {
	try {
		const { DYNAMIC_TRAEFIK_PATH } = paths(!!serverId);
		const configPath = path.join(DYNAMIC_TRAEFIK_PATH, `${appName}.yml`);
		const command = `rm -f ${quote([configPath])}`;

		if (serverId) {
			await execAsyncRemote(serverId, command);
		} else {
			await execAsync(command);
		}
	} catch (error) {
		console.error(`Error removing traefik config for ${appName}:`, error);
	}
};

export const removeTraefikConfigRemote = async (
	appName: string,
	serverId: string,
) => {
	try {
		const { DYNAMIC_TRAEFIK_PATH } = paths(true);
		const configPath = path.join(DYNAMIC_TRAEFIK_PATH, `${appName}.yml`);
		await execAsyncRemote(serverId, `rm -f ${quote([configPath])}`);
	} catch (error) {
		console.error(
			`Error removing remote traefik config for ${appName}:`,
			error,
		);
	}
};

const configLocks = new Map<string, Promise<unknown>>();

export const withTraefikConfigLock = async <T>(
	appName: string,
	serverId: string | null | undefined,
	fn: () => Promise<T>,
): Promise<T> => {
	const key = `${serverId ?? "local"}:${appName}`;
	const previous = configLocks.get(key) ?? Promise.resolve();
	const current = previous.catch(() => {}).then(fn);
	configLocks.set(key, current);
	try {
		return await current;
	} finally {
		if (configLocks.get(key) === current) {
			configLocks.delete(key);
		}
	}
};

export const loadOrCreateConfig = (appName: string): FileConfig => {
	const { DYNAMIC_TRAEFIK_PATH } = paths();
	const configPath = path.join(DYNAMIC_TRAEFIK_PATH, `${appName}.yml`);
	if (fs.existsSync(configPath)) {
		const yamlStr = fs.readFileSync(configPath, "utf8");
		const parsedConfig = (parse(yamlStr) as FileConfig) || {
			http: { routers: {}, services: {} },
		};
		return parsedConfig;
	}
	return { http: { routers: {}, services: {} } };
};

export const loadOrCreateConfigRemote = async (
	serverId: string,
	appName: string,
) => {
	const { DYNAMIC_TRAEFIK_PATH } = paths(true);
	const fileConfig: FileConfig = { http: { routers: {}, services: {} } };
	const configPath = quote([path.join(DYNAMIC_TRAEFIK_PATH, `${appName}.yml`)]);
	const { stdout } = await execAsyncRemote(
		serverId,
		`if [ -e ${configPath} ]; then cat ${configPath}; fi`,
	);

	if (!stdout) return fileConfig;

	const parsedConfig = (parse(stdout) as FileConfig) || {
		http: { routers: {}, services: {} },
	};
	return parsedConfig;
};

export const readConfig = (appName: string) => {
	const { DYNAMIC_TRAEFIK_PATH } = paths();
	const configPath = path.join(DYNAMIC_TRAEFIK_PATH, `${appName}.yml`);
	if (fs.existsSync(configPath)) {
		const yamlStr = fs.readFileSync(configPath, "utf8");
		return yamlStr;
	}
	return null;
};

export const readRemoteConfig = async (serverId: string, appName: string) => {
	const { DYNAMIC_TRAEFIK_PATH } = paths(true);
	const configPath = path.join(DYNAMIC_TRAEFIK_PATH, `${appName}.yml`);
	try {
		const { stdout } = await execAsyncRemote(
			serverId,
			`cat ${quote([configPath])}`,
		);
		if (!stdout) return null;
		return stdout;
	} catch {
		return null;
	}
};

export const readMonitoringConfig = async (dateRange?: {
	start?: string;
	end?: string;
}) => {
	const { DYNAMIC_TRAEFIK_PATH } = paths();
	const configPath = path.join(DYNAMIC_TRAEFIK_PATH, "access.log");
	if (!fs.existsSync(configPath)) {
		return null;
	}

	const MAX_SCAN_LINES = 200_000;
	const MAX_SCAN_BYTES = 64 * 1024 * 1024;
	const limit = dateRange?.start || dateRange?.end ? MAX_SCAN_LINES : 500;
	// Entries can be written slightly out of order; stop a minute past the start.
	const startSecond = dateRange?.start
		? Math.floor(new Date(dateRange.start).getTime() / 1000) * 1000
		: Number.NEGATIVE_INFINITY;
	const stopBefore = startSecond - 60_000;

	const lines: string[] = [];
	let reachedStart = false;
	const collect = (line: string) => {
		const trimmed = line.trim();
		if (!trimmed.startsWith("{") || !trimmed.endsWith("}")) {
			return;
		}
		try {
			const log = JSON.parse(trimmed);
			const time = new Date(log.time).getTime();
			if (time < stopBefore) {
				reachedStart = true;
			} else if (
				time >= startSecond &&
				log.ServiceName !== "dokploy-service-app@file" &&
				log.ServiceName !== "dokploy-entry-service@file"
			) {
				lines.push(trimmed);
			}
		} catch {}
	};

	const file = await fs.promises.open(configPath, "r");
	try {
		let position = (await file.stat()).size;
		let bytesRead = 0;
		let carry = Buffer.alloc(0);
		while (
			position > 0 &&
			bytesRead < MAX_SCAN_BYTES &&
			lines.length < limit &&
			!reachedStart
		) {
			const size = Math.min(64 * 1024, position, MAX_SCAN_BYTES - bytesRead);
			position -= size;
			bytesRead += size;
			const chunk = Buffer.alloc(size);
			await file.read(chunk, 0, size, position);
			// Split on bytes so a multi-byte character cut by the chunk edge stays intact.
			const buffer = Buffer.concat([chunk, carry]);
			let end = buffer.length;
			let newline = buffer.lastIndexOf(0x0a, end - 1);
			while (newline !== -1 && lines.length < limit && !reachedStart) {
				collect(buffer.toString("utf8", newline + 1, end));
				end = newline;
				newline = end > 0 ? buffer.lastIndexOf(0x0a, end - 1) : -1;
			}
			carry = buffer.subarray(0, end);
		}
		if (
			position === 0 &&
			lines.length < limit &&
			!reachedStart &&
			carry.length > 0
		) {
			collect(carry.toString("utf8"));
		}
	} finally {
		await file.close();
	}
	return lines.reverse().join("\n");
};

const MAX_TRAEFIK_FILE_BYTES = 4 * 1024 * 1024;

export const readConfigInPath = async (pathFile: string, serverId?: string) => {
	const configPath = path.join(pathFile);

	if (serverId) {
		const { MAIN_TRAEFIK_PATH } = paths(true);
		const qBase = quote([MAIN_TRAEFIK_PATH]);
		const qFile = quote([configPath]);
		// Confine remote reads strictly to non-symlink regular files inside MAIN_TRAEFIK_PATH (<= 4 MiB).
		const cmd = `
BASE_REAL=$(cd ${qBase} 2>/dev/null && pwd -P) || { echo "Proxy config directory not found" >&2; exit 2; }
if [ -L ${qFile} ]; then echo "Refusing to read symlink" >&2; exit 2; fi
if [ ! -e ${qFile} ]; then exit 0; fi
if [ ! -f ${qFile} ]; then echo "Refusing to read non-regular file" >&2; exit 2; fi
DIR_REAL=$(cd "$(dirname ${qFile})" 2>/dev/null && pwd -P) || { echo "Invalid file directory" >&2; exit 2; }
case "$DIR_REAL" in
	"$BASE_REAL"|"$BASE_REAL"/*) ;;
	*) echo "File resolves outside proxy configuration directory" >&2; exit 2 ;;
esac
SIZE=$(wc -c < ${qFile} | tr -d ' ')
if [ "$SIZE" -gt ${MAX_TRAEFIK_FILE_BYTES} ]; then echo "File exceeds 4 MiB limit" >&2; exit 2; fi
exec cat ${qFile}`;
		const { stdout } = await execAsyncRemote(
			serverId,
			cmd,
			undefined,
			undefined,
			{ timeoutMs: 15_000 },
		);
		if (!stdout) return null;
		return stdout;
	}
	if (fs.existsSync(configPath)) {
		const lstat = fs.lstatSync(configPath);
		if (lstat.isSymbolicLink() || !lstat.isFile()) {
			throw new Error("Refusing to read symlink or non-regular file");
		}
		if (lstat.size > MAX_TRAEFIK_FILE_BYTES) {
			throw new Error("File exceeds 4 MiB limit");
		}
		const yamlStr = fs.readFileSync(configPath, "utf8");
		return yamlStr;
	}
	return null;
};

export const writeConfig = (appName: string, traefikConfig: string) => {
	try {
		const { DYNAMIC_TRAEFIK_PATH } = paths();
		const configPath = path.join(DYNAMIC_TRAEFIK_PATH, `${appName}.yml`);
		fs.writeFileSync(configPath, traefikConfig, "utf8");
	} catch (e) {
		console.error("Error saving the YAML config file:", e);
		throw e;
	}
};

export const writeConfigRemote = async (
	serverId: string,
	appName: string,
	traefikConfig: string,
) => {
	try {
		const { DYNAMIC_TRAEFIK_PATH } = paths(true);
		const configPath = path.join(DYNAMIC_TRAEFIK_PATH, `${appName}.yml`);
		await writeFileRemote(serverId, configPath, traefikConfig);
	} catch (e) {
		console.error("Error saving the YAML config file:", e);
		throw e;
	}
};

export const writeTraefikConfigInPath = async (
	pathFile: string,
	traefikConfig: string,
	serverId?: string,
) => {
	try {
		const configPath = path.join(pathFile);
		const byteLen = Buffer.byteLength(traefikConfig, "utf8");
		if (byteLen > MAX_TRAEFIK_FILE_BYTES) {
			throw new Error("Config file exceeds 4 MiB limit");
		}
		const isSingleFileMount =
			path.basename(configPath) === "haproxy.yml" ||
			path.basename(configPath) === "traefik.yml";
		if (serverId) {
			const { MAIN_TRAEFIK_PATH } = paths(true);
			const dir = path.dirname(configPath);
			const tmpPath = `${configPath}.${process.pid}.${Date.now()}.${Math.random().toString(36).slice(2, 8)}.tmp`;
			const b64 = Buffer.from(traefikConfig, "utf8").toString("base64");
			const qBase = quote([MAIN_TRAEFIK_PATH]);
			const qDir = quote([dir]);
			const qFile = quote([configPath]);
			const qTmp = quote([tmpPath]);
			// haproxy.yml is single-file bind-mounted into dokploy-haproxy; preserve its inode by writing
			// in-place after validating the temp payload so the running container immediately observes edits.
			const commitCmd = isSingleFileMount
				? `cat ${qTmp} > ${qFile} && rm -f ${qTmp}`
				: `mv ${qTmp} ${qFile}`;
			const cmd = `
mkdir -p ${qDir} || exit 1
BASE_REAL=$(cd ${qBase} 2>/dev/null && pwd -P) || { echo "Proxy config directory not found" >&2; exit 2; }
DIR_REAL=$(cd ${qDir} 2>/dev/null && pwd -P) || { echo "Invalid target directory" >&2; exit 2; }
case "$DIR_REAL" in
	"$BASE_REAL"|"$BASE_REAL"/*) ;;
	*) echo "Target resolves outside proxy configuration directory" >&2; exit 2 ;;
esac
if [ -L ${qFile} ] || { [ -e ${qFile} ] && [ ! -f ${qFile} ]; }; then
	echo "Refusing to overwrite symlink or non-regular file" >&2
	exit 2
fi
(printf '%s' ${quote([b64])} | base64 -d > ${qTmp} && [ "$(wc -c < ${qTmp} | tr -d ' ')" = "${byteLen}" ] && ${commitCmd}) || (rm -f ${qTmp}; exit 1)`;
			await execAsyncRemote(serverId, cmd, undefined, undefined, {
				timeoutMs: 15_000,
			});
		} else {
			if (fs.existsSync(configPath)) {
				const lstat = fs.lstatSync(configPath);
				if (lstat.isSymbolicLink() || !lstat.isFile()) {
					throw new Error("Refusing to overwrite symlink or non-regular file");
				}
			}
			if (isSingleFileMount && fs.existsSync(configPath)) {
				// Preserve inode for the single-file bind mount (/etc/dokploy/haproxy/haproxy.yml).
				fs.writeFileSync(configPath, traefikConfig, "utf8");
			} else {
				const tmpPath = `${configPath}.${process.pid}.${Date.now()}.${Math.random().toString(36).slice(2, 8)}.tmp`;
				try {
					fs.writeFileSync(tmpPath, traefikConfig, "utf8");
					fs.renameSync(tmpPath, configPath);
				} catch (err) {
					try {
						fs.unlinkSync(tmpPath);
					} catch {}
					throw err;
				}
			}
		}
	} catch (e) {
		console.error("Error saving the YAML config file:", e);
		throw e;
	}
};

export const writeTraefikConfig = (
	traefikConfig: FileConfig,
	appName: string,
) => {
	try {
		const { DYNAMIC_TRAEFIK_PATH } = paths();
		const configPath = path.join(DYNAMIC_TRAEFIK_PATH, `${appName}.yml`);
		const yamlStr = stringify(traefikConfig);
		fs.writeFileSync(configPath, yamlStr, "utf8");
	} catch (e) {
		console.error("Error saving the YAML config file:", e);
		throw e;
	}
};

export const writeTraefikConfigRemote = async (
	traefikConfig: FileConfig,
	appName: string,
	serverId: string,
) => {
	try {
		const { DYNAMIC_TRAEFIK_PATH } = paths(true);
		const configPath = path.join(DYNAMIC_TRAEFIK_PATH, `${appName}.yml`);
		const yamlStr = stringify(traefikConfig);
		await writeFileRemote(serverId, configPath, yamlStr);
	} catch (e) {
		console.error("Error saving the YAML config file:", e);
		throw e;
	}
};

const isEmptyHttpRoutersAndServices = (traefikConfig: FileConfig) =>
	Object.keys(traefikConfig.http?.routers || {}).length === 0 &&
	Object.keys(traefikConfig.http?.services || {}).length === 0;

export const writeAppTraefikConfig = async (
	traefikConfig: FileConfig,
	appName: string,
	serverId?: string | null,
) => {
	if (isEmptyHttpRoutersAndServices(traefikConfig)) {
		await removeTraefikConfig(appName, serverId);
		return;
	}
	if (serverId) {
		await writeTraefikConfigRemote(traefikConfig, appName, serverId);
	} else {
		writeTraefikConfig(traefikConfig, appName);
	}
};

export const createServiceConfig = (
	appName: string,
	domain: Domain,
): {
	loadBalancer: HttpLoadBalancerService;
} => ({
	loadBalancer: {
		servers: [{ url: `http://${appName}:${domain.port || 80}` }],
		passHostHeader: true,
	},
});
