import {
	chmodSync,
	existsSync,
	mkdirSync,
	readdirSync,
	readFileSync,
	rmSync,
	statSync,
	writeFileSync,
} from "node:fs";
import path from "node:path";
import { isDeepStrictEqual } from "node:util";
import type {
	Container,
	ContainerCreateOptions,
	CreateServiceOptions,
} from "dockerode";
import { parse, stringify } from "yaml";
import { paths } from "../constants";
import { sleep } from "../utils/process/execAsync";
import { getRemoteDocker } from "../utils/servers/remote-docker";
import type { FileConfig } from "../utils/traefik/file-types";
import type { MainTraefikConfig } from "../utils/traefik/types";
import {
	getProxyImageName,
	HAPROXY_CONTAINER_NAME,
	HAPROXY_CONTAINER_SYSCTLS,
	HAPROXY_NOFILE,
	HAPROXY_VERSION,
	LEGACY_TRAEFIK_CONTAINER_NAME,
	NEXT_PROXY_CONTAINER_NAME,
	PREVIOUS_PROXY_CONTAINER_NAME,
	PROXY_CONTAINER_NAME,
	PROXY_ENGINE,
	TRAEFIK_VERSION,
} from "./proxy-config";

export {
	getProxyImageName,
	HAPROXY_CONTAINER_NAME,
	HAPROXY_CONTAINER_SYSCTLS,
	HAPROXY_NOFILE,
	HAPROXY_VERSION,
	LEGACY_TRAEFIK_CONTAINER_NAME,
	PROXY_CONTAINER_NAME,
	PROXY_ENGINE,
	TRAEFIK_VERSION,
};

const SYSTEM_NETWORKS = new Set([
	"dokploy-network",
	"ingress",
	"docker_gwbridge",
	"bridge",
	"host",
	"none",
]);

const proxyUlimits =
	PROXY_ENGINE === "haproxy" && HAPROXY_NOFILE > 0
		? [{ Name: "nofile", Soft: HAPROXY_NOFILE, Hard: HAPROXY_NOFILE }]
		: undefined;

const proxySysctls =
	PROXY_ENGINE === "haproxy" &&
	Object.keys(HAPROXY_CONTAINER_SYSCTLS).length > 0
		? HAPROXY_CONTAINER_SYSCTLS
		: undefined;

export const TRAEFIK_SSL_PORT =
	Number.parseInt(process.env.TRAEFIK_SSL_PORT!, 10) || 443;
export const TRAEFIK_PORT =
	Number.parseInt(process.env.TRAEFIK_PORT!, 10) || 80;
export const TRAEFIK_HTTP3_PORT =
	Number.parseInt(process.env.TRAEFIK_HTTP3_PORT!, 10) || 443;

export interface TraefikOptions {
	env?: string[];
	serverId?: string;
	additionalPorts?: {
		targetPort: number;
		publishedPort: number;
		protocol?: string;
	}[];
}

// Overlapping recreates and restores of one server would remove each other's containers.
const recreateQueue = new Map<string, Promise<void>>();

export const initializeStandaloneTraefik = (options: TraefikOptions = {}) =>
	runQueued(options.serverId, () => recreateStandaloneTraefik(options));

const runQueued = (serverId: string | undefined, task: () => Promise<void>) => {
	const key = serverId ?? "local";
	// Strictly serialize per-server proxy mutations until the prior operation actually settles
	// so two Docker recreates/restores can never overlap and remove each other's containers.
	const prev = recreateQueue.get(key) ?? Promise.resolve();
	const run = prev.then(task);
	const settled = run.catch(() => {});
	recreateQueue.set(key, settled);
	void settled.then(() => {
		if (recreateQueue.get(key) === settled) {
			recreateQueue.delete(key);
		}
	});
	return run;
};

const withForwardedProxyEnv = (
	env: string[] | undefined,
	serverId: string | undefined,
): string[] | undefined => {
	if (serverId || process.env.DOKPLOY_ENTRY_ALLOW_WEBHOOKS !== "true") {
		return env;
	}
	const list = env ? [...env] : [];
	if (
		!list.some((entry) => entry.startsWith("DOKPLOY_ENTRY_ALLOW_WEBHOOKS="))
	) {
		list.push("DOKPLOY_ENTRY_ALLOW_WEBHOOKS=true");
	}
	return list;
};

type KernelLimitKind = "sysctl" | "ulimit" | "both";

const classifyHostKernelLimitError = (
	error: unknown,
): KernelLimitKind | null => {
	const msg = error instanceof Error ? error.message : String(error);
	if (!/rlimit|ulimit|sysctl|operation not permitted|not allowed/i.test(msg)) {
		return null;
	}
	const hasSysctl = /sysctl/i.test(msg);
	const hasUlimit = /rlimit|ulimit|nofile/i.test(msg);
	if (hasSysctl && !hasUlimit) return "sysctl";
	if (hasUlimit && !hasSysctl) return "ulimit";
	return "both";
};

const stripKernelLimitsFromContainerOptions = (
	settings: ContainerCreateOptions,
	kind: KernelLimitKind = "both",
): ContainerCreateOptions => ({
	...settings,
	HostConfig: settings.HostConfig
		? {
				...settings.HostConfig,
				Ulimits:
					kind === "ulimit" || kind === "both"
						? undefined
						: settings.HostConfig.Ulimits,
				Sysctls:
					kind === "sysctl" || kind === "both"
						? undefined
						: settings.HostConfig.Sysctls,
			}
		: undefined,
});

const nextContainerKernelFallback = (
	settings: ContainerCreateOptions,
	error: unknown,
): ContainerCreateOptions | null => {
	const kind = classifyHostKernelLimitError(error);
	if (!kind) return null;
	const hasUlimits = Boolean(settings.HostConfig?.Ulimits);
	const hasSysctls = Boolean(settings.HostConfig?.Sysctls);
	if (!hasUlimits && !hasSysctls) return null;
	if (kind === "sysctl" && hasSysctls) {
		return stripKernelLimitsFromContainerOptions(settings, "sysctl");
	}
	if (kind === "ulimit" && hasUlimits) {
		return stripKernelLimitsFromContainerOptions(settings, "ulimit");
	}
	return stripKernelLimitsFromContainerOptions(settings, "both");
};

const stripKernelLimitsFromServiceOptions = (
	settings: CreateServiceOptions,
	kind: KernelLimitKind = "both",
): CreateServiceOptions => ({
	...settings,
	TaskTemplate:
		settings.TaskTemplate &&
		"ContainerSpec" in settings.TaskTemplate &&
		settings.TaskTemplate.ContainerSpec
			? {
					...settings.TaskTemplate,
					ContainerSpec: {
						...settings.TaskTemplate.ContainerSpec,
						Ulimits:
							kind === "ulimit" || kind === "both"
								? undefined
								: settings.TaskTemplate.ContainerSpec.Ulimits,
						Sysctls:
							kind === "sysctl" || kind === "both"
								? undefined
								: settings.TaskTemplate.ContainerSpec.Sysctls,
					},
				}
			: settings.TaskTemplate,
});

const nextServiceKernelFallback = (
	settings: CreateServiceOptions,
	error: unknown,
): CreateServiceOptions | null => {
	const kind = classifyHostKernelLimitError(error);
	if (!kind) return null;
	const containerSpec =
		settings.TaskTemplate && "ContainerSpec" in settings.TaskTemplate
			? settings.TaskTemplate.ContainerSpec
			: undefined;
	const hasUlimits = Boolean(containerSpec?.Ulimits);
	const hasSysctls = Boolean(containerSpec?.Sysctls);
	if (!hasUlimits && !hasSysctls) return null;
	if (kind === "sysctl" && hasSysctls) {
		return stripKernelLimitsFromServiceOptions(settings, "sysctl");
	}
	if (kind === "ulimit" && hasUlimits) {
		return stripKernelLimitsFromServiceOptions(settings, "ulimit");
	}
	return stripKernelLimitsFromServiceOptions(settings, "both");
};

const snapshotSwarmTaskIds = async (
	docker: Awaited<ReturnType<typeof getRemoteDocker>>,
	serviceName: string,
): Promise<Set<string>> => {
	const ids = new Set<string>();
	if (typeof (docker as { listTasks?: unknown }).listTasks !== "function") {
		return ids;
	}
	try {
		const tasks = (await docker.listTasks({
			filters: JSON.stringify({ service: [serviceName] }),
		})) as Array<{ ID?: string }>;
		for (const t of tasks) {
			if (t.ID) ids.add(t.ID);
		}
	} catch {
		// Ignore task listing failures (e.g. new service not created yet)
	}
	return ids;
};

const detectSwarmKernelLimitRejection = async (
	docker: Awaited<ReturnType<typeof getRemoteDocker>>,
	serviceName: string,
	prevTaskIds: Set<string>,
): Promise<Error | null> => {
	if (typeof (docker as { listTasks?: unknown }).listTasks !== "function") {
		return null;
	}
	for (let attempt = 0; attempt < 4; attempt++) {
		await sleep(1000);
		let tasks: Array<{
			ID?: string;
			Status?: { State?: string; Err?: string };
		}>;
		try {
			tasks = (await docker.listTasks({
				filters: JSON.stringify({ service: [serviceName] }),
			})) as typeof tasks;
		} catch {
			return null;
		}
		const fresh = tasks.filter((task) => !task.ID || !prevTaskIds.has(task.ID));
		if (fresh.some((task) => task.Status?.State === "running")) {
			return null;
		}
		const rejected = fresh.find(
			(task) =>
				(task.Status?.State === "rejected" ||
					task.Status?.State === "failed") &&
				task.Status?.Err &&
				classifyHostKernelLimitError(task.Status.Err) !== null,
		);
		if (rejected?.Status?.Err) {
			return new Error(rejected.Status.Err);
		}
	}
	return null;
};

const recreateStandaloneTraefik = async ({
	env,
	serverId,
	additionalPorts = [],
}: TraefikOptions) => {
	const { MAIN_TRAEFIK_PATH, DYNAMIC_TRAEFIK_PATH } = paths(!!serverId);
	const imageName = getProxyImageName();
	const containerName = PROXY_CONTAINER_NAME;
	const proxyLabel = PROXY_ENGINE === "haproxy" ? "HAProxy" : "Traefik";

	const exposedPorts: Record<string, {}> = {
		[`${TRAEFIK_PORT}/tcp`]: {},
		[`${TRAEFIK_SSL_PORT}/tcp`]: {},
		[`${TRAEFIK_HTTP3_PORT}/udp`]: {},
	};

	const portBindings: Record<string, Array<{ HostPort: string }>> = {
		[`${TRAEFIK_PORT}/tcp`]: [{ HostPort: TRAEFIK_PORT.toString() }],
		[`${TRAEFIK_SSL_PORT}/tcp`]: [{ HostPort: TRAEFIK_SSL_PORT.toString() }],
		[`${TRAEFIK_HTTP3_PORT}/udp`]: [
			{ HostPort: TRAEFIK_HTTP3_PORT.toString() },
		],
	};

	const enableDashboard = additionalPorts.some(
		(port) =>
			port.targetPort === 8080 && (port.protocol ?? "tcp") === "tcp",
	);

	if (enableDashboard) {
		exposedPorts["8080/tcp"] = {};
		portBindings["8080/tcp"] = [{ HostPort: "8080" }];
	}

	for (const port of additionalPorts) {
		const portKey = `${port.targetPort}/${port.protocol ?? "tcp"}`;
		exposedPorts[portKey] = {};
		portBindings[portKey] = [{ HostPort: port.publishedPort.toString() }];
	}

	const settings: ContainerCreateOptions = {
		name: NEXT_PROXY_CONTAINER_NAME,
		Image: imageName,
		NetworkingConfig: {
			EndpointsConfig: {
				"dokploy-network": {
					Aliases: [HAPROXY_CONTAINER_NAME, LEGACY_TRAEFIK_CONTAINER_NAME],
				},
			},
		},
		ExposedPorts: exposedPorts,
		HostConfig: {
			Ulimits: proxyUlimits,
			...(proxySysctls ? { Sysctls: proxySysctls } : {}),
			RestartPolicy: {
				Name: "always",
			},
			Binds: [
				`${MAIN_TRAEFIK_PATH}/haproxy.yml:/etc/haproxy/haproxy.yml`,
				`${DYNAMIC_TRAEFIK_PATH}:/etc/dokploy/haproxy/dynamic`,
				"/var/run/docker.sock:/var/run/docker.sock",
				...(!serverId &&
				existsSync("/etc/dokploy/entry-path") &&
				existsSync("/etc/dokploy/.better_auth_secret")
					? [
							"/etc/dokploy/entry-path:/etc/dokploy/entry-path:ro",
							"/etc/dokploy/.better_auth_secret:/etc/dokploy/.better_auth_secret:ro",
						]
					: []),
			],
			PortBindings: portBindings,
		},
		Env: withForwardedProxyEnv(env, serverId),
	};

	const docker = await getRemoteDocker(serverId);
	await restoreBackupTraefikUnlocked(serverId);
	await ensureTraefikImage(serverId);

	// Kept until the new container stays up, so it can be restored on failure.
	let currentInfo = await docker
		.getContainer(containerName)
		.inspect()
		.catch(() => null);
	// Smooth upgrade from an existing dokploy-traefik container when switching to HAProxy.
	if (!currentInfo && containerName !== LEGACY_TRAEFIK_CONTAINER_NAME) {
		currentInfo = await docker
			.getContainer(LEGACY_TRAEFIK_CONTAINER_NAME)
			.inspect()
			.catch(() => null);
	}
	const current = currentInfo ? docker.getContainer(currentInfo.Id) : null;
	const oldShortId = currentInfo?.Id?.slice(0, 12);
	const otherNetworks = Object.entries(
		currentInfo?.NetworkSettings?.Networks ?? {},
	).filter(([name]) => !SYSTEM_NETWORKS.has(name));

	const buildEndpointConfig = (endpoint: {
		Aliases?: string[] | null;
		IPAMConfig?: { IPv4Address?: string; IPv6Address?: string } | null;
	}) => {
		const aliases = endpoint.Aliases?.filter((a: string) => a !== oldShortId);
		const ipam: { IPv4Address?: string; IPv6Address?: string } = {};
		if (endpoint.IPAMConfig?.IPv4Address) {
			ipam.IPv4Address = endpoint.IPAMConfig.IPv4Address;
		}
		if (endpoint.IPAMConfig?.IPv6Address) {
			ipam.IPv6Address = endpoint.IPAMConfig.IPv6Address;
		}
		return {
			...(aliases?.length ? { Aliases: aliases } : {}),
			...(Object.keys(ipam).length > 0 ? { IPAMConfig: ipam } : {}),
		};
	};
	const hasStaticIPAM = (endpoint: {
		IPAMConfig?: { IPv4Address?: string; IPv6Address?: string } | null;
	}) => Boolean(endpoint.IPAMConfig?.IPv4Address || endpoint.IPAMConfig?.IPv6Address);

	let created: Container | undefined;
	let movedAside = false;
	let activeSettings = settings;
	const createOnly = async (opts: ContainerCreateOptions) => {
		const container = await docker.createContainer(opts);
		created = container;
		return container;
	};
	// Connect dynamic-IP extra networks before stopping the old container, and defer
	// static-IPAM networks (e.g. gateway-edge 10.120.52.2) until after the old container
	// stops so Docker does not reject duplicate static IP reservations.
	const connectOtherNetworks = async (
		container: Container,
		includeStaticIPAM: boolean,
	) => {
		for (const [, endpoint] of otherNetworks) {
			const isStatic = hasStaticIPAM(endpoint);
			if (isStatic !== includeStaticIPAM) continue;
			await docker.getNetwork(endpoint.NetworkID).connect({
				Container: container.id,
				EndpointConfig: buildEndpointConfig(endpoint),
			});
		}
	};
	// Ensure local haproxy.yml & custom certificate YAMLs reference /etc/dokploy/haproxy/
	// before mounting /etc/dokploy/haproxy/dynamic into the new container (handles seamless
	// upgrades from pre-rename Update Server installs).
	if (!serverId) {
		try {
			const staticPath = path.join(MAIN_TRAEFIK_PATH, "haproxy.yml");
			if (existsSync(staticPath)) {
				const raw = readFileSync(staticPath, "utf8");
				if (raw.includes("/etc/dokploy/traefik/")) {
					writeFileSync(
						staticPath,
						raw.replaceAll("/etc/dokploy/traefik/", "/etc/dokploy/haproxy/"),
						"utf8",
					);
				}
			}
			const certsDir = path.join(DYNAMIC_TRAEFIK_PATH, "certificates");
			if (existsSync(certsDir)) {
				for (const entry of readdirSync(certsDir, { withFileTypes: true })) {
					if (!entry.isDirectory()) continue;
					const certYml = path.join(certsDir, entry.name, "certificate.yml");
					if (!existsSync(certYml)) continue;
					const raw = readFileSync(certYml, "utf8");
					if (raw.includes("/etc/dokploy/traefik/")) {
						writeFileSync(
							certYml,
							raw.replaceAll("/etc/dokploy/traefik/", "/etc/dokploy/haproxy/"),
							"utf8",
						);
					}
				}
			}
		} catch (migErr) {
			console.warn("Legacy proxy path rewrite skipped:", migErr);
		}
	}
	const createWithKernelFallback = async () => {
		while (true) {
			try {
				return await createOnly(activeSettings);
			} catch (createErr) {
				const fallback = nextContainerKernelFallback(activeSettings, createErr);
				if (!fallback) {
					throw createErr;
				}
				activeSettings = fallback;
			}
		}
	};
	try {
		// Created first so an interrupted update can be detected.
		// Fall back selectively (ulimits vs sysctls) on restricted hosts (LXC/rootless/low fs.nr_open)
		// without retrying createContainer if a subsequent network.connect fails.
		created = await createWithKernelFallback();
		await connectOtherNetworks(created, false);
		if (current) {
			await docker
				.getContainer(PREVIOUS_PROXY_CONTAINER_NAME)
				.remove({ force: true })
				.catch(() => {});
			await current.stop().catch(() => {});
			await current.rename({ name: PREVIOUS_PROXY_CONTAINER_NAME });
			movedAside = true;
			await sleep(5000);
		}
		await connectOtherNetworks(created, true);
		await created.rename({ name: containerName });
		while (true) {
			try {
				await created.start();
				break;
			} catch (startErr) {
				const fallback = nextContainerKernelFallback(activeSettings, startErr);
				if (!fallback) {
					throw startErr;
				}
				await created.remove({ force: true }).catch(() => {});
				created = undefined;
				activeSettings = fallback;
				created = await createWithKernelFallback();
				await connectOtherNetworks(created, false);
				await connectOtherNetworks(created, true);
				await created.rename({ name: containerName });
			}
		}
		await waitUntilStable(created, proxyLabel);
	} catch (error) {
		if (!current) {
			await created?.remove({ force: true }).catch(() => {});
			console.log(`${proxyLabel} Not Found: Starting `, error);
			return;
		}
		if (!movedAside) {
			const now = await current.inspect().catch(() => null);
			if (currentInfo?.State.Running && !now?.State.Running) {
				await current.start();
			}
			await created?.remove({ force: true }).catch(() => {});
			throw error;
		}
		await created?.remove({ force: true }).catch(() => {});
		const reason = error instanceof Error ? error.message : String(error);
		const restoreName = currentInfo?.Name?.replace(/^\//, "") || containerName;
		try {
			await current.rename({ name: restoreName });
			if (currentInfo?.State.Running) {
				await current.start();
			}
		} catch (restoreError) {
			throw new Error(
				`${reason}. Restoring the previous ${proxyLabel} also failed: ${restoreError instanceof Error ? restoreError.message : restoreError}`,
			);
		}
		throw new Error(`${reason}. The previous ${proxyLabel} was restored.`);
	}

	await current?.remove({ force: true }).catch(() => {});
	console.log(`${proxyLabel} Started ✅`);
};

// Undoes an update interrupted by a Dokploy restart (serialized via runQueued).
export const restoreBackupTraefik = (serverId?: string) =>
	runQueued(serverId, () => restoreBackupTraefikUnlocked(serverId));

const restoreBackupTraefikUnlocked = async (serverId?: string) => {
	const docker = await getRemoteDocker(serverId);
	const inspect = (name: string) =>
		docker
			.getContainer(name)
			.inspect()
			.catch(() => null);
	const nextInfo = await inspect(NEXT_PROXY_CONTAINER_NAME);
	const backupInfo = await inspect(PREVIOUS_PROXY_CONTAINER_NAME);
	if (!nextInfo && !backupInfo) {
		return;
	}
	let currentInfo = await inspect(PROXY_CONTAINER_NAME);
	const currentUnhealthyState =
		currentInfo &&
		(currentInfo.State.Status === "created" ||
			currentInfo.State.Status === "exited" ||
			currentInfo.State.Status === "dead" ||
			currentInfo.State.Restarting ||
			(nextInfo !== null && !currentInfo.State.Running));
	if (currentInfo && backupInfo && currentUnhealthyState) {
		await docker.getContainer(currentInfo.Id).remove({ force: true });
		currentInfo = null;
	}
	if (currentInfo) {
		if (nextInfo && !currentInfo.State.Running) {
			await docker.getContainer(currentInfo.Id).start();
		}
	} else if (backupInfo) {
		const backup = docker.getContainer(backupInfo.Id);
		if (backupInfo.State.Running) {
			await backup.stop().catch(() => {});
		}
		try {
			await backup.rename({ name: PROXY_CONTAINER_NAME });
		} finally {
			await backup.start();
		}
		console.log(
			`Restored ${PROXY_CONTAINER_NAME} left behind by an interrupted recreate`,
		);
	}
	if (nextInfo) {
		await docker.getContainer(nextInfo.Id).remove({ force: true });
	}
};

// docker.pull resolves before the download ends and reports errors in the stream.
export const ensureTraefikImage = async (serverId?: string) => {
	const imageName = getProxyImageName();
	const docker = await getRemoteDocker(serverId);
	const image = docker.getImage(imageName);
	if (
		await image.inspect().then(
			() => true,
			() => false,
		)
	) {
		return;
	}
	const stream = await docker.pull(imageName);
	await new Promise<void>((resolve, reject) => {
		docker.modem.followProgress(
			stream,
			(error: Error | null, events: { error?: string }[] = []) => {
				const failed = events.find((event) => event.error);
				if (error || failed) {
					reject(error ?? new Error(failed?.error));
				} else {
					resolve();
				}
			},
		);
	});
	await image.inspect();
};

// restart: always hides a container that exits on start.
const waitUntilStable = async (
	container: Container,
	proxyLabel = "HAProxy",
) => {
	await sleep(3000);
	const first = await container.inspect();
	await sleep(2000);
	const second = await container.inspect();
	if (
		second.State.Running &&
		second.State.StartedAt === first.State.StartedAt
	) {
		return;
	}
	const logs = await container
		.logs({ stdout: true, stderr: true, tail: 5 })
		.catch(() => null);
	const lastLine = logs ? lastLogLine(logs) : "";
	throw new Error(
		`The new ${proxyLabel} container stopped right after starting${lastLine ? `: ${lastLine}` : ""}`,
	);
};

const ANSI_COLOR = new RegExp(`${String.fromCharCode(27)}\\[[0-9;]*m`, "g");

// Non-TTY container logs come in frames with an 8-byte header.
export const lastLogLine = (logs: Buffer) => {
	let text = "";
	for (let offset = 0; offset + 8 <= logs.length; ) {
		const size = logs.readUInt32BE(offset + 4);
		text += logs.subarray(offset + 8, offset + 8 + size).toString();
		offset += 8 + size;
	}
	const lines = text.replace(ANSI_COLOR, "").trim().split("\n");
	return (lines.at(-1) ?? "").trim().slice(0, 300);
};

export const initializeTraefikService = (options: TraefikOptions) =>
	runQueued(options.serverId, () => recreateTraefikService(options));

const recreateTraefikService = async ({
	env,
	additionalPorts = [],
	serverId,
}: TraefikOptions) => {
	const { MAIN_TRAEFIK_PATH, DYNAMIC_TRAEFIK_PATH } = paths(!!serverId);
	const imageName = getProxyImageName();
	const appName = PROXY_CONTAINER_NAME;
	const proxyLabel = PROXY_ENGINE === "haproxy" ? "HAProxy" : "Traefik";

	const settings: CreateServiceOptions = {
		Name: appName,
		TaskTemplate: {
			ContainerSpec: {
				Ulimits: proxyUlimits,
				...(proxySysctls ? { Sysctls: proxySysctls } : {}),
				Image: imageName,
				Env: withForwardedProxyEnv(env, serverId),
				Mounts: [
					{
						Type: "bind",
						Source: `${MAIN_TRAEFIK_PATH}/haproxy.yml`,
						Target: "/etc/haproxy/haproxy.yml",
					},
					{
						Type: "bind",
						Source: DYNAMIC_TRAEFIK_PATH,
						Target: "/etc/dokploy/haproxy/dynamic",
					},
					{
						Type: "bind",
						Source: "/var/run/docker.sock",
						Target: "/var/run/docker.sock",
					},
					...(!serverId &&
					existsSync("/etc/dokploy/entry-path") &&
					existsSync("/etc/dokploy/.better_auth_secret")
						? [
								{
									Type: "bind" as const,
									Source: "/etc/dokploy/entry-path",
									Target: "/etc/dokploy/entry-path",
									ReadOnly: true,
								},
								{
									Type: "bind" as const,
									Source: "/etc/dokploy/.better_auth_secret",
									Target: "/etc/dokploy/.better_auth_secret",
									ReadOnly: true,
								},
							]
						: []),
				],
			},
			Networks: [
				{
					Target: "dokploy-network",
					Aliases: [HAPROXY_CONTAINER_NAME, LEGACY_TRAEFIK_CONTAINER_NAME],
				},
			],
			Placement: {
				Constraints: ["node.role==manager"],
			},
		},
		Mode: {
			Replicated: {
				Replicas: 1,
			},
		},
		EndpointSpec: {
			Ports: [
				{
					TargetPort: TRAEFIK_SSL_PORT,
					PublishedPort: TRAEFIK_SSL_PORT,
					PublishMode: "host",
					Protocol: "tcp",
				},
				{
					TargetPort: TRAEFIK_HTTP3_PORT,
					PublishedPort: TRAEFIK_HTTP3_PORT,
					PublishMode: "host",
					Protocol: "udp",
				},
				{
					TargetPort: TRAEFIK_PORT,
					PublishedPort: TRAEFIK_PORT,
					PublishMode: "host",
					Protocol: "tcp",
				},

				...additionalPorts.map((port) => ({
					TargetPort: port.targetPort,
					PublishedPort: port.publishedPort,
					Protocol: port.protocol as "tcp" | "udp" | "sctp" | undefined,
					PublishMode: "host" as const,
				})),
			],
		},
	};
	const docker = await getRemoteDocker(serverId);
	await ensureTraefikImage(serverId);

	const service = docker.getService(appName);
	let existing: any = null;
	try {
		existing = await service.inspect();
	} catch (err: any) {
		if (err?.statusCode !== 404) {
			throw err;
		}
	}

	const excludedNetworkTargets = new Set<string>(SYSTEM_NETWORKS);
	await Promise.all(
		["dokploy-network", "ingress", "docker_gwbridge"].map(async (netName) => {
			const id = await docker
				.getNetwork(netName)
				.inspect()
				.then((info: { Id?: string }) => info?.Id)
				.catch(() => undefined);
			if (id) excludedNetworkTargets.add(id);
		}),
	);

	const mergePreservedNetworks = (
		base: CreateServiceOptions,
		sourceNetworks?: Array<{ Target?: string; Aliases?: string[] }>,
	): CreateServiceOptions => {
		if (!sourceNetworks || sourceNetworks.length === 0) return base;
		const extras = sourceNetworks.filter(
			(net): net is { Target: string; Aliases?: string[] } =>
				typeof net?.Target === "string" &&
				net.Target.length > 0 &&
				!excludedNetworkTargets.has(net.Target),
		);
		if (extras.length === 0) return base;
		return {
			...base,
			TaskTemplate: {
				...base.TaskTemplate,
				Networks: [...(base.TaskTemplate?.Networks ?? []), ...extras],
			},
		};
	};

	const updateServiceWithKernelFallback = async (
		opts: CreateServiceOptions,
		versionIndex: number,
		forceUpdate: number,
	): Promise<{ activeOpts: CreateServiceOptions; prevTaskIds: Set<string> }> => {
		let activeOpts = opts;
		let prevTaskIds = await snapshotSwarmTaskIds(docker, appName);
		while (true) {
			try {
				prevTaskIds = await snapshotSwarmTaskIds(docker, appName);
				await service.update({
					version: versionIndex,
					...activeOpts,
					TaskTemplate: {
						...activeOpts.TaskTemplate,
						ForceUpdate: forceUpdate,
					},
				});
				return { activeOpts, prevTaskIds };
			} catch (err) {
				const fallback = nextServiceKernelFallback(activeOpts, err);
				if (!fallback) {
					throw err;
				}
				activeOpts = fallback;
			}
		}
	};

	const reconcileSwarmRuntimeKernelRejection = async (
		currentOpts: CreateServiceOptions,
		initialPrevTaskIds: Set<string>,
	) => {
		let activeOpts = currentOpts;
		let prevTaskIds = initialPrevTaskIds;
		while (true) {
			const spec =
				activeOpts.TaskTemplate && "ContainerSpec" in activeOpts.TaskTemplate
					? activeOpts.TaskTemplate.ContainerSpec
					: undefined;
			if (!spec?.Ulimits && !spec?.Sysctls) return;
			const rejection = await detectSwarmKernelLimitRejection(
				docker,
				appName,
				prevTaskIds,
			);
			if (!rejection) return;
			const fallback = nextServiceKernelFallback(activeOpts, rejection);
			if (!fallback) return;
			const refreshed: any = await service.inspect();
			const updated = await updateServiceWithKernelFallback(
				fallback,
				Number.parseInt(refreshed.Version.Index, 10),
				(refreshed.Spec?.TaskTemplate?.ForceUpdate ?? 0) + 1,
			);
			activeOpts = updated.activeOpts;
			prevTaskIds = updated.prevTaskIds;
		}
	};

	if (existing) {
		const baseOpts = mergePreservedNetworks(
			settings,
			existing.Spec?.TaskTemplate?.Networks,
		);
		const updated = await updateServiceWithKernelFallback(
			baseOpts,
			Number.parseInt(existing.Version.Index, 10),
			(existing.Spec?.TaskTemplate?.ForceUpdate ?? 0) + 1,
		);
		await reconcileSwarmRuntimeKernelRejection(
			updated.activeOpts,
			updated.prevTaskIds,
		);
		console.log(`${proxyLabel} Updated ✅`);
		return;
	}

	let legacyInfo: any = null;
	let legacyNetworks: Array<{ Target?: string; Aliases?: string[] }> | undefined;
	// Remove legacy Swarm service before binding host ports 80/443 on the new HAProxy Swarm service.
	if (appName !== LEGACY_TRAEFIK_CONTAINER_NAME) {
		const legacy = docker.getService(LEGACY_TRAEFIK_CONTAINER_NAME);
		legacyInfo = await legacy.inspect().catch(() => null);
		if (legacyInfo) {
			legacyNetworks = legacyInfo.Spec?.TaskTemplate?.Networks;
			await legacy.remove();
			await sleep(5000);
		}
	}

	let activeOpts = mergePreservedNetworks(settings, legacyNetworks);
	const prevTaskIds = new Set<string>();
	while (true) {
		try {
			await docker.createService(activeOpts);
			break;
		} catch (err) {
			const fallback = nextServiceKernelFallback(activeOpts, err);
			if (!fallback) {
				if (legacyInfo?.Spec) {
					await docker.createService(legacyInfo.Spec).catch(() => {});
				}
				throw err;
			}
			activeOpts = fallback;
		}
	}
	try {
		await reconcileSwarmRuntimeKernelRejection(activeOpts, prevTaskIds);
	} catch (err) {
		if (legacyInfo?.Spec) {
			await docker
				.getService(appName)
				.remove()
				.catch(() => {});
			await docker.createService(legacyInfo.Spec).catch(() => {});
		}
		throw err;
	}
	console.log(`${proxyLabel} Started ✅`);
};

const LOCALHOST_ROUTER_NAME = "dokploy-router-app";
const LOCALHOST_ROUTER = {
	rule: "Host(`dokploy.docker.localhost`) && PathPrefix(`/`)",
	service: "dokploy-service-app",
	entryPoints: ["web"],
};

// Exposed the panel on port 80 via a spoofed Host header (#5036).
const removeLocalhostRouter = (configFilePath: string) => {
	try {
		const config = parse(readFileSync(configFilePath, "utf8")) as FileConfig;
		const routers = config?.http?.routers;
		const hasDefault = isDeepStrictEqual(
			routers?.[LOCALHOST_ROUTER_NAME],
			LOCALHOST_ROUTER,
		);
		if (hasDefault) delete routers?.[LOCALHOST_ROUTER_NAME];
		// Traefik rejects an empty `routers: {}` or `http: {}` and stops loading every file.
		// Also repairs installs where a previous release already wrote it.
		const isEmpty = !!routers && Object.keys(routers).length === 0;
		if (!hasDefault && !isEmpty) return;
		if (isEmpty) delete config.http?.routers;
		if (config.http && Object.keys(config.http).length === 0)
			delete config.http;
		writeFileSync(configFilePath, stringify(config), "utf8");
		console.log(
			hasDefault
				? "Removed the default dokploy.docker.localhost router"
				: "Removed an empty routers map from dokploy.yml",
		);
	} catch (error) {
		console.error(
			`Could not check ${configFilePath} for the default router`,
			error,
		);
	}
};

export const createDefaultServerTraefikConfig = () => {
	const { DYNAMIC_TRAEFIK_PATH } = paths();
	const configFilePath = path.join(DYNAMIC_TRAEFIK_PATH, "dokploy.yml");
	const isProduction = process.env.NODE_ENV === "production";

	if (existsSync(configFilePath)) {
		if (isProduction) {
			removeLocalhostRouter(configFilePath);
		}
		console.log("Default traefik config already exists");
		return;
	}

	const appName = "dokploy";
	const serviceURLDefault = `http://${appName}:${process.env.PORT || 3000}`;
	const config: FileConfig = {
		http: {
			...(isProduction
				? {}
				: { routers: { [LOCALHOST_ROUTER_NAME]: { ...LOCALHOST_ROUTER } } }),
			services: {
				[`${appName}-service-app`]: {
					loadBalancer: {
						servers: [{ url: serviceURLDefault }],
						passHostHeader: true,
					},
				},
			},
		},
	};

	const yamlStr = stringify(config);
	mkdirSync(DYNAMIC_TRAEFIK_PATH, { recursive: true });
	writeFileSync(
		path.join(DYNAMIC_TRAEFIK_PATH, `${appName}.yml`),
		yamlStr,
		"utf8",
	);
};

export const getDefaultTraefikConfig = () => {
	const configObject: MainTraefikConfig = {
		global: {
			sendAnonymousUsage: false,
		},
		providers: {
			...(process.env.NODE_ENV === "development"
				? {
						docker: {
							defaultRule:
								"Host(`{{ trimPrefix `/` .Name }}.docker.localhost`)",
						},
					}
				: {
						swarm: {
							exposedByDefault: false,
							watch: true,
						},
						docker: {
							exposedByDefault: false,
							watch: true,
							network: "dokploy-network",
						},
					}),
			file: {
				directory: "/etc/dokploy/haproxy/dynamic",
				watch: true,
			},
		},
		entryPoints: {
			web: {
				address: `:${TRAEFIK_PORT}`,
			},
			websecure: {
				address: `:${TRAEFIK_SSL_PORT}`,
				http3: {
					advertisedPort: TRAEFIK_HTTP3_PORT,
				},
				...(process.env.NODE_ENV === "production" && {
					http: {
						tls: {
							certResolver: "letsencrypt",
						},
					},
				}),
			},
		},
		api: {
			insecure: false,
		},
		...(process.env.NODE_ENV === "production" && {
			certificatesResolvers: {
				letsencrypt: {
					acme: {
						email: "test@localhost.com",
						storage: "/etc/dokploy/haproxy/dynamic/acme.json",
						httpChallenge: {
							entryPoint: "web",
						},
					},
				},
			},
		}),
	};

	const yamlStr = stringify(configObject);

	return yamlStr;
};

export const getDefaultServerTraefikConfig = (withSwarmProvider = true) => {
	const configObject: MainTraefikConfig = {
		providers: {
			...(withSwarmProvider && {
				swarm: {
					exposedByDefault: false,
					watch: true,
				},
			}),
			docker: {
				exposedByDefault: false,
				watch: true,
				network: "dokploy-network",
			},
			file: {
				directory: "/etc/dokploy/haproxy/dynamic",
				watch: true,
			},
		},
		entryPoints: {
			web: {
				address: `:${TRAEFIK_PORT}`,
			},
			websecure: {
				address: `:${TRAEFIK_SSL_PORT}`,
				http3: {
					advertisedPort: TRAEFIK_HTTP3_PORT,
				},
				http: {
					tls: {
						certResolver: "letsencrypt",
					},
				},
			},
		},
		api: {
			insecure: false,
		},
		certificatesResolvers: {
			letsencrypt: {
				acme: {
					email: "test@localhost.com",
					storage: "/etc/dokploy/haproxy/dynamic/acme.json",
					httpChallenge: {
						entryPoint: "web",
					},
				},
			},
		},
	};

	const yamlStr = stringify(configObject);

	return yamlStr;
};

export const createDefaultTraefikConfig = () => {
	const { MAIN_TRAEFIK_PATH, DYNAMIC_TRAEFIK_PATH } = paths();
	const mainConfig = path.join(MAIN_TRAEFIK_PATH, "haproxy.yml");
	const acmeJsonPath = path.join(DYNAMIC_TRAEFIK_PATH, "acme.json");

	if (existsSync(acmeJsonPath)) {
		chmodSync(acmeJsonPath, "600");
	}

	// Create the haproxy directory first
	mkdirSync(MAIN_TRAEFIK_PATH, { recursive: true });

	// Check if haproxy.yml exists and handle the case where it might be a directory
	if (existsSync(mainConfig)) {
		const stats = statSync(mainConfig);
		if (stats.isDirectory()) {
			// If haproxy.yml is a directory, remove it
			console.log("Found haproxy.yml as directory, removing it...");
			rmSync(mainConfig, { recursive: true, force: true });
		} else if (stats.isFile()) {
			console.log("Main config already exists");
			return;
		}
	}

	const yamlStr = getDefaultTraefikConfig();
	writeFileSync(mainConfig, yamlStr, "utf8");
	console.log("HAProxy config created successfully");
};

export const getDefaultMiddlewares = () => {
	const defaultMiddlewares = {
		http: {
			middlewares: {
				"redirect-to-https": {
					redirectScheme: {
						scheme: "https",
						permanent: true,
					},
				},
			},
		},
	};
	const yamlStr = stringify(defaultMiddlewares);
	return yamlStr;
};
export const createDefaultMiddlewares = () => {
	const { DYNAMIC_TRAEFIK_PATH } = paths();
	const middlewaresPath = path.join(DYNAMIC_TRAEFIK_PATH, "middlewares.yml");
	if (existsSync(middlewaresPath)) {
		console.log("Default middlewares already exists");
		return;
	}
	const yamlStr = getDefaultMiddlewares();
	mkdirSync(DYNAMIC_TRAEFIK_PATH, { recursive: true });
	writeFileSync(middlewaresPath, yamlStr, "utf8");
};
