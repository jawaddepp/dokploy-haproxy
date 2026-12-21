import { readdirSync } from "node:fs";
import { join, posix } from "node:path";
import {
	execAsync,
	execAsyncRemote,
} from "@dokploy/server/utils/process/execAsync";
import { and, eq, isNull } from "drizzle-orm";

import semver from "semver";
import { quote } from "shell-quote";
import { docker } from "../constants";
import { db } from "../db";
import { compose } from "../db/schema";
import {
	getOfficialProxyRepositories,
	getProxyRecommendedVersion,
	HAPROXY_CONTAINER_NAME,
	LEGACY_TRAEFIK_CONTAINER_NAME,
	PREVIOUS_PROXY_CONTAINER_NAME,
	PROXY_CONTAINER_NAME,
	PROXY_ENGINE,
} from "../setup/proxy-config";
import {
	ensureTraefikImage,
	initializeStandaloneTraefik,
	initializeTraefikService,
	restoreBackupTraefik,
	TRAEFIK_HTTP3_PORT,
	TRAEFIK_PORT,
	TRAEFIK_SSL_PORT,
	type TraefikOptions,
} from "../setup/traefik-setup";
export interface IUpdateData {
	latestVersion: string | null;
	updateAvailable: boolean;
}

export const DEFAULT_UPDATE_DATA: IUpdateData = {
	latestVersion: null,
	updateAvailable: false,
};

/** Returns current Dokploy docker image tag or `latest` by default. */
export const getDokployImageTag = () => {
	return process.env.RELEASE_TAG || "latest";
};

/** Returns Dokploy docker service image digest */
export const getServiceImageDigest = async () => {
	const { stdout } = await execAsync(
		"docker service inspect dokploy --format '{{.Spec.TaskTemplate.ContainerSpec.Image}}'",
	);

	const currentDigest = stdout.trim().split("@")[1];

	if (!currentDigest) {
		throw new Error("Could not get current service image digest");
	}

	return currentDigest;
};

const splitImageReference = (image: string) => {
	// Swarm service images carry a @sha256 digest.
	const reference = image.split("@")[0] ?? "";
	const tagStart = reference.lastIndexOf(":");
	// A colon followed by a slash is a registry port, not a tag.
	if (tagStart === -1 || reference.slice(tagStart).includes("/")) {
		return { repository: reference, tag: null };
	}
	return {
		repository: reference.slice(0, tagStart),
		tag: reference.slice(tagStart + 1),
	};
};

const getGhcrUpdateData = async (
	imageRepo: string,
	currentVersion: string,
	explicitTag?: string | null,
): Promise<IUpdateData> => {
	const currentImageTag = explicitTag || getDokployImageTag();
	const tokenRes = await fetch(
		`https://ghcr.io/token?service=ghcr.io&scope=${encodeURIComponent(`repository:${imageRepo}:pull`)}`,
		{
			method: "GET",
			signal: AbortSignal.timeout(15_000),
		},
	);
	if (!tokenRes.ok) {
		return DEFAULT_UPDATE_DATA;
	}
	const tokenBody = (await tokenRes.json()) as { token?: string };
	if (!tokenBody.token) {
		return DEFAULT_UPDATE_DATA;
	}
	const authHeaders = {
		Authorization: `Bearer ${tokenBody.token}`,
		Accept: [
			"application/vnd.oci.image.index.v1+json",
			"application/vnd.docker.distribution.manifest.list.v2+json",
			"application/vnd.oci.image.manifest.v1+json",
			"application/vnd.docker.distribution.manifest.v2+json",
		].join(", "),
	};
	const manifestRes = await fetch(
		`https://ghcr.io/v2/${imageRepo}/manifests/${encodeURIComponent(currentImageTag)}`,
		{
			method: "HEAD",
			headers: authHeaders,
			signal: AbortSignal.timeout(15_000),
		},
	);
	if (!manifestRes.ok) {
		return DEFAULT_UPDATE_DATA;
	}
	const remoteDigest = manifestRes.headers.get("docker-content-digest")?.trim();
	if (!remoteDigest) {
		return DEFAULT_UPDATE_DATA;
	}

	let currentDigest: string | null = null;
	try {
		currentDigest = await getServiceImageDigest();
	} catch {
		// Service may not be running in Swarm mode or may not carry a pinned digest.
	}
	if (currentDigest) {
		return {
			latestVersion: currentImageTag,
			updateAvailable: currentDigest !== remoteDigest,
		};
	}

	// Fallback to semver tag comparison if local Swarm digest isn't available.
	const tagsRes = await fetch(`https://ghcr.io/v2/${imageRepo}/tags/list`, {
		method: "GET",
		headers: { Authorization: `Bearer ${tokenBody.token}` },
		signal: AbortSignal.timeout(15_000),
	});
	if (!tagsRes.ok) {
		return DEFAULT_UPDATE_DATA;
	}
	const tagsBody = (await tagsRes.json()) as { tags?: string[] };
	const semverTags = (tagsBody.tags ?? [])
		.map((tag) => ({ tag, clean: semver.clean(tag) }))
		.filter((t): t is { tag: string; clean: string } => Boolean(t.clean))
		.sort((a, b) => semver.rcompare(a.clean, b.clean));
	const newest = semverTags[0];
	const cleanedCurrent = semver.clean(currentVersion);
	if (!newest || !cleanedCurrent) {
		return DEFAULT_UPDATE_DATA;
	}
	return {
		latestVersion: newest.tag,
		updateAvailable: semver.gt(newest.clean, cleanedCurrent),
	};
};

/** Returns latest version number and information whether server update is available by comparing current image's digest against the configured registry (GHCR by default, or Docker Hub for upstream images). */
export const getUpdateData = async (
	currentVersion: string,
): Promise<IUpdateData> => {
	try {
		const dokployImage = (
			process.env.DOKPLOY_IMAGE || "ghcr.io/jawaddepp/dokploy-haproxy/panel"
		).trim();
		const { repository, tag } = splitImageReference(dokployImage);
		if (repository.startsWith("ghcr.io/")) {
			const repo = repository.slice("ghcr.io/".length);
			if (repo) {
				return await getGhcrUpdateData(repo, currentVersion, tag);
			}
		}
		if (
			repository !== "dokploy/dokploy" &&
			repository !== "docker.io/dokploy/dokploy"
		) {
			return DEFAULT_UPDATE_DATA;
		}

		const baseUrl =
			"https://hub.docker.com/v2/repositories/dokploy/dokploy/tags";
		let url: string | null = `${baseUrl}?page_size=100`;
		let allResults: { digest: string; name: string }[] = [];

		// Fetch bounded pages of tags from Docker Hub with timeout.
		const MAX_PAGES = 20;
		let pages = 0;
		while (url && pages < MAX_PAGES) {
			pages++;
			const response = await fetch(url, {
				method: "GET",
				headers: { "Content-Type": "application/json" },
				signal: AbortSignal.timeout(15_000),
			});
			if (!response.ok) {
				break;
			}

			const data = (await response.json()) as {
				next: string | null;
				results?: { digest: string; name: string }[];
			};
			if (Array.isArray(data.results)) {
				allResults = allResults.concat(data.results);
			}
			url = data?.next ?? null;
		}

		const currentImageTag = getDokployImageTag();

		// Special handling for canary and feature branches
		// For development versions (canary/feature), don't perform update checks
		// These are unstable versions that change frequently, and users on these
		// branches are expected to manually manage updates
		if (currentImageTag === "canary" || currentImageTag === "feature") {
			const currentDigest = await getServiceImageDigest();
			const latestDigest = allResults.find(
				(t) => t.name === currentImageTag,
			)?.digest;
			if (!latestDigest) {
				return DEFAULT_UPDATE_DATA;
			}
			if (currentDigest !== latestDigest) {
				return {
					latestVersion: currentImageTag,
					updateAvailable: true,
				};
			}
			return {
				latestVersion: currentImageTag,
				updateAvailable: false,
			};
		}

		// For stable versions, use semver comparison
		// Find the "latest" tag and get its digest
		const latestTag = allResults.find((t) => t.name === "latest");

		if (!latestTag) {
			return DEFAULT_UPDATE_DATA;
		}

		// Find the versioned tag (v0.x.x) that has the same digest as "latest"
		const latestVersionTag = allResults.find(
			(t) => t.digest === latestTag.digest && t.name.startsWith("v"),
		);

		if (!latestVersionTag) {
			return DEFAULT_UPDATE_DATA;
		}

		const latestVersion = latestVersionTag.name;

		// Use semver to compare versions for stable releases
		const cleanedCurrent = semver.clean(currentVersion);
		const cleanedLatest = semver.clean(latestVersion);

		if (!cleanedCurrent || !cleanedLatest) {
			return DEFAULT_UPDATE_DATA;
		}

		// Check if the latest version is greater than the current version
		const updateAvailable = semver.gt(cleanedLatest, cleanedCurrent);

		return {
			latestVersion,
			updateAvailable,
		};
	} catch (error) {
		console.error("Error fetching update data:", error);
		return DEFAULT_UPDATE_DATA;
	}
};

interface TreeDataItem {
	id: string;
	name: string;
	type: "file" | "directory";
	children?: TreeDataItem[];
}

export const readDirectory = async (
	dirPath: string,
	serverId?: string,
): Promise<TreeDataItem[]> => {
	if (serverId) {
		const { stdout } = await execAsyncRemote(
			serverId,
			`sh -c 'if [ -d "$1" ]; then find "$1/" -mindepth 1 -type d -exec printf "d\\t%s\\0" {} +; find "$1/" -mindepth 1 -type f -exec printf "f\\t%s\\0" {} +; fi' -- ${quote([dirPath])}`,
			undefined,
			undefined,
			{ timeoutMs: 15_000 },
		);
		const normalizedRoot = posix.normalize(dirPath).replace(/\/+$/, "") || "/";
		const entries: Array<{ type: "directory" | "file"; fullPath: string }> = [];
		for (const record of stdout.split("\0")) {
			if (!record) continue;
			const tabIdx = record.indexOf("\t");
			if (tabIdx !== 1) continue;
			const kind = record[0];
			const fullPath = posix.normalize(record.slice(2)).replace(/\/+$/, "");
			if (
				!fullPath ||
				fullPath === normalizedRoot ||
				(normalizedRoot !== "/" && !fullPath.startsWith(`${normalizedRoot}/`))
			) {
				continue;
			}
			entries.push({
				type: kind === "d" ? "directory" : "file",
				fullPath,
			});
		}
		entries.sort((a, b) => {
			const depthDiff =
				a.fullPath.split("/").length - b.fullPath.split("/").length;
			if (depthDiff !== 0) return depthDiff;
			if (a.type !== b.type) return a.type === "directory" ? -1 : 1;
			return a.fullPath.localeCompare(b.fullPath);
		});
		const remoteResult: TreeDataItem[] = [];
		const dirMap = new Map<string, TreeDataItem[]>();
		dirMap.set(normalizedRoot, remoteResult);
		for (const entry of entries) {
			const parentDir = posix.dirname(entry.fullPath);
			const parentList = dirMap.get(parentDir);
			if (!parentList) continue;
			const name = posix.basename(entry.fullPath);
			if (entry.type === "directory") {
				const dirNode: TreeDataItem = {
					id: entry.fullPath,
					name,
					type: "directory",
					children: [],
				};
				parentList.push(dirNode);
				dirMap.set(entry.fullPath, dirNode.children as TreeDataItem[]);
			} else {
				parentList.push({
					id: entry.fullPath,
					name,
					type: "file",
				});
			}
		}
		return remoteResult;
	}

	const stack = [dirPath];
	const result: TreeDataItem[] = [];
	const parentMap: Record<string, TreeDataItem[]> = {};

	while (stack.length > 0) {
		const currentPath = stack.pop();
		if (!currentPath) continue;

		const items = readdirSync(currentPath, { withFileTypes: true });
		const currentDirectoryResult: TreeDataItem[] = [];

		for (const item of items) {
			const fullPath = join(currentPath, item.name);
			if (item.isDirectory()) {
				stack.push(fullPath);
				const directoryItem: TreeDataItem = {
					id: fullPath,
					name: item.name,
					type: "directory",
					children: [],
				};
				currentDirectoryResult.push(directoryItem);
				parentMap[fullPath] = directoryItem.children as TreeDataItem[];
			} else if (item.isFile()) {
				const fileItem: TreeDataItem = {
					id: fullPath,
					name: item.name,
					type: "file",
				};
				currentDirectoryResult.push(fileItem);
			}
		}

		if (parentMap[currentPath]) {
			parentMap[currentPath].push(...currentDirectoryResult);
		} else {
			result.push(...currentDirectoryResult);
		}
	}
	return result;
};

export const getDockerResourceType = async (
	resourceName: string,
	serverId?: string,
) => {
	try {
		let result = "";
		const command = `
RESOURCE_NAME=${quote([resourceName])}
if docker service inspect "$RESOURCE_NAME" >/dev/null 2>&1; then
	echo "service"
elif docker container inspect "$RESOURCE_NAME" >/dev/null 2>&1; then
	echo "standalone"
else
	echo "unknown"
fi`;

		if (serverId) {
			const { stdout } = await execAsyncRemote(serverId, command);
			result = stdout.trim();
		} else {
			const { stdout } = await execAsync(command);
			result = stdout.trim();
		}
		if (result === "service") {
			return "service";
		}
		if (result === "standalone") {
			return "standalone";
		}
		return "unknown";
	} catch (error) {
		console.error(error);
		return "unknown";
	}
};

export const reloadDockerResource = async (
	resourceName: string,
	serverId?: string,
	version?: string,
) => {
	const resourceType = await getDockerResourceType(resourceName, serverId);
	let command = "";
	if (resourceType === "service") {
		if (resourceName === "dokploy") {
			const currentImageTag = getDokployImageTag();
			let imageTag = version;
			if (currentImageTag === "canary" || currentImageTag === "feature") {
				imageTag = currentImageTag;
			}

			if (imageTag) {
				const dokployImage = (
					process.env.DOKPLOY_IMAGE ||
					"ghcr.io/jawaddepp/dokploy-haproxy/panel"
				).trim();
				const { repository } = splitImageReference(dokployImage);
				command = `docker service update --detach --force --image ${quote([`${repository}:${imageTag}`])} ${quote([resourceName])}`;
			} else {
				command = `docker service update --detach --force ${quote([resourceName])}`;
			}
		} else {
			command = `docker service update --force ${quote([resourceName])}`;
		}
	} else if (resourceType === "standalone") {
		command = `docker restart ${quote([resourceName])}`;
	} else {
		throw new Error("Resource type not found");
	}
	if (serverId) {
		await execAsyncRemote(serverId, command);
	} else {
		await execAsync(command);
	}
};

export const readEnvironmentVariables = async (
	resourceName: string,
	serverId?: string,
) => (await readEnvironmentVariableList(resourceName, serverId)).join("\n");

export const readEnvironmentVariableList = async (
	resourceName: string,
	serverId?: string,
): Promise<string[]> => {
	const resourceType = await getDockerResourceType(resourceName, serverId);
	let command = "";
	if (resourceType === "service") {
		command = `docker service inspect ${quote([resourceName])} --format '{{json .Spec.TaskTemplate.ContainerSpec.Env}}'`;
	} else if (resourceType === "standalone") {
		command = `docker container inspect ${quote([resourceName])} --format '{{json .Config.Env}}'`;
	} else {
		throw new Error("Resource type not found");
	}
	let result = "";
	if (serverId) {
		const { stdout } = await execAsyncRemote(serverId, command);
		result = stdout.trim();
	} else {
		const { stdout } = await execAsync(command);
		result = stdout.trim();
	}
	if (result === "null") {
		return [];
	}
	return JSON.parse(result) ?? [];
};

export const readPorts = async (
	resourceName: string,
	serverId?: string,
): Promise<
	{ targetPort: number; publishedPort: number; protocol?: string }[]
> => {
	const resourceType = await getDockerResourceType(resourceName, serverId);
	let command = "";
	if (resourceType === "service") {
		command = `docker service inspect ${quote([resourceName])} --format '{{json .Spec.EndpointSpec.Ports}}'`;
	} else if (resourceType === "standalone") {
		command = `docker container inspect ${quote([resourceName])} --format '{{json .NetworkSettings.Ports}}'`;
	} else {
		throw new Error("Resource type not found");
	}
	let result = "";
	if (serverId) {
		const { stdout } = await execAsyncRemote(serverId, command);
		result = stdout.trim();
	} else {
		const { stdout } = await execAsync(command);
		result = stdout.trim();
	}

	if (result === "null") {
		return [];
	}

	const parsedResult = JSON.parse(result);
	const standardPorts = new Set([
		80,
		443,
		TRAEFIK_PORT,
		TRAEFIK_SSL_PORT,
		TRAEFIK_HTTP3_PORT,
	]);

	if (resourceType === "service") {
		return (Array.isArray(parsedResult) ? parsedResult : [])
			.map((port: any) => ({
				targetPort: port.TargetPort,
				publishedPort: port.PublishedPort,
				protocol: port.Protocol,
			}))
			.filter((port: any) => !standardPorts.has(port.targetPort));
	}
	const ports: {
		targetPort: number;
		publishedPort: number;
		protocol?: string;
	}[] = [];
	const seenPorts = new Set<string>();
	for (const key in parsedResult) {
		if (Object.hasOwn(parsedResult, key)) {
			const containerPortMappings = parsedResult[key];
			// Exposed but unpublished ports (e.g. "8080/tcp": null) have null bindings in Docker inspect.
			if (
				!Array.isArray(containerPortMappings) ||
				containerPortMappings.length === 0
			) {
				continue;
			}
			const protocol = key.split("/")[1];
			const targetPort = Number.parseInt(key.split("/")[0] ?? "0", 10);

			// Take only the first mapping to avoid duplicates (IPv4 and IPv6)
			const firstMapping = containerPortMappings[0];
			if (firstMapping?.HostPort) {
				const publishedPort = Number.parseInt(firstMapping.HostPort, 10);
				if (Number.isNaN(publishedPort)) continue;
				const portKey = `${targetPort}-${publishedPort}-${protocol}`;
				if (!seenPorts.has(portKey)) {
					seenPorts.add(portKey);
					ports.push({
						targetPort: targetPort,
						publishedPort: publishedPort,
						protocol: protocol,
					});
				}
			}
		}
	}
	return ports.filter((port) => !standardPorts.has(port.targetPort));
};

export const DOKPLOY_PANEL_PORT = 3000;

export const PANEL_PORT_RECOVERY_COMMAND = `docker service update --publish-add published=${DOKPLOY_PANEL_PORT},target=${DOKPLOY_PANEL_PORT},mode=host dokploy`;

export const isPanelPortPublished = async () => {
	const ports = await readPorts("dokploy");
	return ports.some((port) => port.targetPort === DOKPLOY_PANEL_PORT);
};

export const isRequestFromPanelHost = (
	requestHost: string | undefined,
	panelHost: string | null | undefined,
) => {
	if (!requestHost || !panelHost) return false;
	try {
		const { hostname, port } = new URL(`http://${requestHost}`);
		if (Number(port) === DOKPLOY_PANEL_PORT) return false;
		return hostname === panelHost.trim().toLowerCase();
	} catch {
		return false;
	}
};

export const togglePanelPort = async (enable: boolean) => {
	const resourceType = await getDockerResourceType("dokploy");
	if (resourceType !== "service") {
		throw new Error(
			"The Dokploy panel is not running as a Docker Swarm service, the port can't be managed from the UI",
		);
	}
	const publishFlag = enable
		? `--publish-add published=${DOKPLOY_PANEL_PORT},target=${DOKPLOY_PANEL_PORT},mode=host`
		: `--publish-rm published=${DOKPLOY_PANEL_PORT},target=${DOKPLOY_PANEL_PORT},mode=host --publish-rm published=${DOKPLOY_PANEL_PORT},target=${DOKPLOY_PANEL_PORT},mode=ingress`;
	await execAsync(`docker service update --detach ${publishFlag} dokploy`);
};

export const checkPortInUse = async (
	port: number,
	serverId?: string,
): Promise<{ isInUse: boolean; conflictingContainer?: string }> => {
	try {
		// Check if port is in use by a running Docker container (excluding active proxy standalone or Swarm task containers)
		const dockerCommand = `docker ps --format '{{.Names}}' | grep -Ev '^/?(${HAPROXY_CONTAINER_NAME}|${LEGACY_TRAEFIK_CONTAINER_NAME})(\\.|$)' | while read name; do docker port "$name" 2>/dev/null | grep -Eq ':${port}([^0-9]|$)' && echo "$name" && break; done || true`;
		const { stdout: dockerOut } = serverId
			? await execAsyncRemote(serverId, dockerCommand)
			: await execAsync(dockerCommand);

		const container = dockerOut.trim();

		if (container) {
			return {
				isInUse: true,
				conflictingContainer: `container "${container}"`,
			};
		}

		// Check if port is in use by a host-level service (non-Docker)
		// Dokploy runs inside a container, so we spawn an ephemeral container
		// with --net=host to share the host's network stack and use nc -z to
		// check if something is listening on the port
		const hostCommand = `docker run --rm --net=host busybox sh -c 'nc -z 0.0.0.0 ${port} 2>/dev/null && echo in_use || echo free'`;
		const { stdout: hostOut } = serverId
			? await execAsyncRemote(serverId, hostCommand)
			: await execAsync(hostCommand);

		if (hostOut.includes("in_use")) {
			return {
				isInUse: true,
				conflictingContainer: "a host-level service",
			};
		}

		return { isInUse: false };
	} catch (error) {
		console.error("Error checking port availability:", error);
		return { isInUse: false };
	}
};

export const writeTraefikSetup = async (input: TraefikOptions) => {
	let resourceType = await getDockerResourceType(
		PROXY_CONTAINER_NAME,
		input.serverId,
	);
	if (
		resourceType === "unknown" &&
		PROXY_CONTAINER_NAME !== LEGACY_TRAEFIK_CONTAINER_NAME
	) {
		resourceType = await getDockerResourceType(
			LEGACY_TRAEFIK_CONTAINER_NAME,
			input.serverId,
		);
	}
	if (resourceType === "unknown") {
		const backupType = await getDockerResourceType(
			PREVIOUS_PROXY_CONTAINER_NAME,
			input.serverId,
		);
		if (backupType === "standalone") {
			await restoreBackupTraefik(input.serverId);
			resourceType = await getDockerResourceType(
				PROXY_CONTAINER_NAME,
				input.serverId,
			);
		}
	}

	if (resourceType === "service") {
		await initializeTraefikService({
			env: input.env,
			additionalPorts: input.additionalPorts,
			serverId: input.serverId,
		});
		await reconnectServicesToTraefik(input.serverId);
	} else if (resourceType === "standalone") {
		await initializeStandaloneTraefik({
			env: input.env,
			additionalPorts: input.additionalPorts,
			serverId: input.serverId,
		});

		await reconnectServicesToTraefik(input.serverId);
	} else {
		throw new Error("Proxy resource type not found");
	}
};

export const parseTraefikImageVersion = (image: string) => {
	const { tag } = splitImageReference(image);
	return tag ? (semver.coerce(tag)?.version ?? null) : null;
};

// The exec helpers have no timeout of their own.
const rejectAfter = <T>(promise: Promise<T>, ms: number, message: string) => {
	let timer: ReturnType<typeof setTimeout> | undefined;
	const deadline = new Promise<never>((_, reject) => {
		timer = setTimeout(() => reject(new Error(message)), ms);
	});
	return Promise.race([promise, deadline]).finally(() => clearTimeout(timer));
};

type TraefikVersionStatus =
	| "not-found"
	| "custom"
	| "unknown"
	| "outdated"
	| "up-to-date"
	| "newer";

export const getTraefikOverview = async (serverId?: string) => {
	const recommendedVersion = getProxyRecommendedVersion();

	const candidates = Array.from(
		new Set([
			PROXY_CONTAINER_NAME,
			HAPROXY_CONTAINER_NAME,
			LEGACY_TRAEFIK_CONTAINER_NAME,
		]),
	).join(" ");
	// Inspect active proxy container/service (prefer running candidates first, falling back to stopped ones).
	const command = `
if ! docker info >/dev/null 2>&1; then
	echo "docker-unavailable"
else
	found=""
	for name in ${candidates}; do
		if docker service inspect "$name" >/dev/null 2>&1; then
			task=$(docker service ps "$name" --filter desired-state=running --no-trunc -q | head -n 1)
			if [ -n "$task" ] && [ "$(docker inspect "$task" --format '{{.Status.State}}' 2>/dev/null)" = "running" ]; then
				docker inspect "$task" --format '{{.Spec.ContainerSpec.Image}}|{{.Status.State}}|{{.Status.Timestamp}}'
				found="1"
				break
			fi
		elif [ "$(docker container inspect "$name" --format '{{.State.Running}}' 2>/dev/null)" = "true" ]; then
			docker container inspect "$name" --format '{{.Config.Image}}|{{.State.Status}}|{{.State.StartedAt}}'
			found="1"
			break
		fi
	done
	if [ -z "$found" ]; then
		for name in ${candidates}; do
			if docker service inspect "$name" >/dev/null 2>&1; then
				task=$(docker service ps "$name" --filter desired-state=running --no-trunc -q | head -n 1)
				[ -z "$task" ] && task=$(docker service ps "$name" --no-trunc -q | head -n 1)
				if [ -n "$task" ]; then
					docker inspect "$task" --format '{{.Spec.ContainerSpec.Image}}|{{.Status.State}}|{{.Status.Timestamp}}'
				else
					echo "$(docker service inspect "$name" --format '{{.Spec.TaskTemplate.ContainerSpec.Image}}')|stopped|"
				fi
				found="1"
				break
			elif docker container inspect "$name" >/dev/null 2>&1; then
				docker container inspect "$name" --format '{{.Config.Image}}|{{.State.Status}}|{{.State.StartedAt}}'
				found="1"
				break
			fi
		done
	fi
	[ -z "$found" ] && echo "missing"
fi`;
	const { stdout } = await rejectAfter(
		serverId ? execAsyncRemote(serverId, command) : execAsync(command),
		30_000,
		"Timed out reading the proxy status from this server after 30 seconds.",
	);
	const output = stdout.trim();

	if (output === "docker-unavailable") {
		throw new Error(
			"Docker is not reachable on this server. Check that it is installed and running.",
		);
	}
	if (output === "missing") {
		return {
			engine: PROXY_ENGINE,
			recommendedEngine: PROXY_ENGINE,
			state: null,
			startedAt: null,
			image: null,
			currentVersion: null,
			recommendedVersion,
			versionStatus: "not-found" as const,
		};
	}

	const [image = "", state = "", startedAt = ""] = output.split("|");
	const { repository } = splitImageReference(image);
	const lowerRepo = repository.toLowerCase();
	const detectedEngine =
		lowerRepo === "traefik" || lowerRepo.endsWith("/traefik")
			? ("traefik" as const)
			: lowerRepo.includes("haproxy")
				? ("haproxy" as const)
				: PROXY_ENGINE;
	const currentVersion = parseTraefikImageVersion(image);
	const target = semver.coerce(recommendedVersion)?.version;
	const officialRepos = getOfficialProxyRepositories();

	let versionStatus: TraefikVersionStatus = "up-to-date";
	if (!officialRepos.includes(repository)) {
		versionStatus = "custom";
	} else if (!currentVersion || !target) {
		versionStatus = "unknown";
	} else if (detectedEngine !== PROXY_ENGINE) {
		versionStatus = "outdated";
	} else if (semver.lt(currentVersion, target)) {
		versionStatus = "outdated";
	} else if (semver.gt(currentVersion, target)) {
		versionStatus = "newer";
	}

	return {
		engine: detectedEngine,
		recommendedEngine: PROXY_ENGINE,
		state: state || null,
		startedAt: state === "running" && startedAt ? startedAt : null,
		image,
		currentVersion,
		recommendedVersion,
		versionStatus,
	};
};

// Stays under proxy timeouts (~100s); the download continues in the background.
export const pullTraefikImage = (serverId?: string) =>
	rejectAfter(
		ensureTraefikImage(serverId),
		90_000,
		"the download took longer than 90 seconds. It continues in the background, so try again in a minute.",
	);

export const reconnectServicesToTraefik = async (serverId?: string) => {
	const composeResult = await db.query.compose.findMany({
		where: and(
			serverId ? eq(compose.serverId, serverId) : isNull(compose.serverId),
			eq(compose.isolatedDeployment, true),
		),
	});

	if (composeResult.length === 0) {
		return;
	}
	let commands = "";

	for (const compose of composeResult) {
		commands += `for cid in $(docker ps --filter "name=^/?${HAPROXY_CONTAINER_NAME}(\\.|$)" -q) $(docker ps --filter "name=^/?${LEGACY_TRAEFIK_CONTAINER_NAME}(\\.|$)" -q); do docker network connect ${quote([compose.appName])} "$cid" >/dev/null 2>&1 || true; done\n`;
	}

	if (serverId) {
		await execAsyncRemote(serverId, commands);
	} else {
		await execAsync(commands);
	}
};

export const keepTraefikServiceConnected = async () => {
	const reconnect = () =>
		reconnectServicesToTraefik().catch((error) =>
			console.error("Failed to reconnect isolated networks to Traefik", error),
		);
	const watch = async () => {
		try {
			const standalone = await docker
				.getContainer(PROXY_CONTAINER_NAME)
				.inspect()
				.then(
					() => true,
					() =>
						docker
							.getContainer(LEGACY_TRAEFIK_CONTAINER_NAME)
							.inspect()
							.then(
								() => true,
								() => false,
							),
				);
			if (standalone) return;

			// Docker's `label` filter ANDs duplicate keys; filter Swarm service name per event in JS instead.
			const events = await docker.getEvents({
				filters: {
					type: ["container"],
					event: ["start"],
				},
			});
			const watchedServices = new Set([
				PROXY_CONTAINER_NAME,
				HAPROXY_CONTAINER_NAME,
				LEGACY_TRAEFIK_CONTAINER_NAME,
			]);
			let stopped = false;
			const restart = () => {
				if (stopped) return;
				stopped = true;
				if ("destroy" in events && typeof events.destroy === "function") {
					events.destroy();
				}
				const timer = setTimeout(watch, 5000);
				timer.unref();
			};
			let buffer = "";
			const MAX_EVENT_BUFFER = 1024 * 1024;
			events.on("data", (chunk: Buffer | string) => {
				buffer += chunk.toString();
				if (buffer.length > MAX_EVENT_BUFFER) {
					buffer = "";
					return;
				}
				const lines = buffer.split("\n");
				buffer = lines.pop() ?? "";
				for (const raw of lines) {
					const line = raw.trim();
					if (!line) continue;
					try {
						const evt = JSON.parse(line) as {
							Actor?: { Attributes?: Record<string, string> };
						};
						const svc =
							evt.Actor?.Attributes?.["com.docker.swarm.service.name"];
						if (svc && watchedServices.has(svc)) {
							void reconnect();
						}
					} catch {
						// Ignore malformed/partial Docker event lines
					}
				}
			});
			events.on("error", restart);
			events.on("end", restart);
			events.on("close", restart);
			await reconnect();
		} catch (error) {
			console.error("Failed to watch the Traefik service", error);
			const timer = setTimeout(watch, 5000);
			timer.unref();
		}
	};
	await watch();
};
