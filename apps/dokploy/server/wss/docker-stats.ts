import type http from "node:http";
import {
	docker,
	execAsync,
	getHostSystemStats,
	IS_CLOUD,
	recordAdvancedStats,
	validateRequest,
} from "@dokploy/server";
import { quote } from "shell-quote";
import { WebSocketServer } from "ws";
import { canAccessDockerOverWss, isServiceContainerName } from "./authorize";
import { findServiceAppName } from "./container-ownership";
import { hasPlanOverWss, isSignInBlockedOverWss } from "./plan";
import {
	auditWssConnection,
	handleWssConnection,
	isAllowedWssOrigin,
	isUpgradeHandled,
	markUpgradeHandled,
	parseWssRequestUrl,
	rejectUpgrade,
} from "./utils";

type AppType = "application" | "stack" | "docker-compose";
const VALID_APP_TYPES = new Set<AppType>([
	"application",
	"stack",
	"docker-compose",
]);

// Swarm task names are "<service>.<slot>.<taskId>"; the manager's local
// `docker ps` only sees containers scheduled on this host, so a task running
// on another node looks identical to a stopped one. `docker service ps` is
// swarm-aggregated and answers from the manager regardless of which node the
// task landed on, so we use it here to tell the two cases apart.
const findRemoteSwarmNode = async (
	appName: string,
	appType: AppType,
): Promise<string | null> => {
	if (appType === "docker-compose") {
		return null;
	}

	// `docker service ps --format {{.Name}}` only prints "<service>.<slot>",
	// never the taskId, so we match on the task ID instead — the last segment
	// of the stack task name — rather than trying to reconstruct the full name.
	const [serviceName, taskId] =
		appType === "stack"
			? [appName.split(".").slice(0, -2).join("."), appName.split(".").pop()]
			: [appName, null];

	if (!serviceName) {
		return null;
	}

	try {
		const { stdout } = await execAsync(
			`docker service ps ${quote([serviceName])} --filter "desired-state=running" --no-trunc --format '{"ID":"{{.ID}}","Node":"{{.Node}}","CurrentState":"{{.CurrentState}}"}'`,
			{ timeout: 10_000 },
		);

		for (const line of stdout.trim().split("\n")) {
			if (!line) continue;
			const task = JSON.parse(line);
			const isMatch = taskId ? task.ID === taskId : true;
			if (isMatch && task.CurrentState?.startsWith("Running")) {
				return task.Node;
			}
		}
	} catch {
		// Not a swarm service (or the swarm CLI isn't available) — fall back to "not running".
	}

	return null;
};

export const setupDockerStatsMonitoringSocketServer = (
	server: http.Server<typeof http.IncomingMessage, typeof http.ServerResponse>,
) => {
	const activeStatsTopics = new Map<string, StatsTopic>();
	const wssTerm = new WebSocketServer({
		noServer: true,
		path: "/listen-docker-stats-monitoring",
		maxPayload: 64 * 1024,
	});

	server.on("upgrade", (req, socket, head) => {
		if (isUpgradeHandled(socket) || socket.destroyed) {
			return;
		}
		const url = parseWssRequestUrl(req);
		if (!url) {
			rejectUpgrade(socket, 400, "Bad Request");
			return;
		}
		const { pathname } = url;

		if (pathname === "/_next/webpack-hmr") {
			return;
		}
		if (pathname === "/listen-docker-stats-monitoring") {
			markUpgradeHandled(socket);
			if (socket.listenerCount("error") === 0) {
				socket.on("error", () => {});
			}
			if (!isAllowedWssOrigin(req)) {
				rejectUpgrade(socket, 403, "Forbidden");
				return;
			}
			wssTerm.handleUpgrade(req, socket, head, function done(ws) {
				wssTerm.emit("connection", ws, req);
			});
		}
	});

	handleWssConnection(wssTerm, "docker-stats", async (ws, req) => {
		const url = parseWssRequestUrl(req);
		if (!url) {
			ws.close(1008, "Invalid request URL");
			return;
		}

		if (IS_CLOUD) {
			ws.send("This feature is not available in the cloud version.");
			ws.close();
			return;
		}
		const appName = url.searchParams.get("appName");
		const rawAppType = url.searchParams.get("appType") || "application";
		if (!VALID_APP_TYPES.has(rawAppType as AppType)) {
			ws.close(4000, "Invalid appType");
			return;
		}
		const appType = rawAppType as AppType;
		const serviceId = url.searchParams.get("serviceId");
		const { user, session } = await validateRequest(req);
		auditWssConnection(ws, req, { user, session });
		if (!(await hasPlanOverWss(user, session))) {
			ws.close(4003, "Subscribe to a plan to use Dokploy");
			return;
		}
		if (isSignInBlockedOverWss(session)) {
			ws.close(4003, "This organization requires a stronger sign-in method");
			return;
		}

		if (!appName) {
			ws.close(4000, "appName no provided");
			return;
		}

		if (
			!/^[a-zA-Z0-9][a-zA-Z0-9_.-]*$/.test(appName) ||
			appName.includes("..")
		) {
			ws.close(4000, "Invalid appName");
			return;
		}

		if (!user || !session) {
			ws.close();
			return;
		}

		if (!(await canAccessDockerOverWss(user, session, null, serviceId))) {
			ws.close(4003, "Not authorized");
			return;
		}

		// Service access only covers that service's containers, so pin the
		// request to them instead of trusting appName.
		const serviceAppName = serviceId
			? await findServiceAppName(serviceId)
			: null;
		if (
			serviceId &&
			(!serviceAppName ||
				!isServiceContainerName(appName, appType, serviceAppName))
		) {
			ws.close(4003, "Not authorized");
			return;
		}

		// Client may have disconnected during the awaits; a later close handler would never fire.
		if (ws.readyState !== ws.OPEN) {
			return;
		}

		subscribeStatsTopic(
			activeStatsTopics,
			{
				appName,
				appType,
				serviceId: serviceId ?? null,
				serviceAppName: serviceAppName ?? null,
			},
			ws,
		);
	});
};

interface StatsTopicKey {
	appName: string;
	appType: AppType;
	serviceId: string | null;
	serviceAppName: string | null;
}

interface StatsTopic {
	subscribers: Set<import("ws").WebSocket>;
	intervalId: ReturnType<typeof setInterval>;
	heartbeatId: ReturnType<typeof setInterval>;
	isPolling: boolean;
}

const MAX_WS_BUFFERED_BYTES = 1_000_000;
const STATS_HEARTBEAT_MS = 30_000;
const wsAliveState = new WeakMap<import("ws").WebSocket, boolean>();

const subscribeStatsTopic = (
	activeStatsTopics: Map<string, StatsTopic>,
	meta: StatsTopicKey,
	ws: import("ws").WebSocket,
) => {
	const topicKey = `${meta.appType}:${meta.appName}:${meta.serviceId ?? ""}:${meta.serviceAppName ?? ""}`;
	let topic = activeStatsTopics.get(topicKey);

	if (!topic) {
		const newTopic: StatsTopic = {
			subscribers: new Set(),
			isPolling: false,
			heartbeatId: setInterval(() => {
				for (const client of Array.from(newTopic.subscribers)) {
					if (client.readyState !== client.OPEN) {
						continue;
					}
					if (wsAliveState.get(client) === false) {
						client.terminate();
						continue;
					}
					wsAliveState.set(client, false);
					try {
						client.ping();
					} catch {
						client.terminate();
					}
				}
			}, STATS_HEARTBEAT_MS),
			intervalId: setInterval(async () => {
				if (newTopic.isPolling || newTopic.subscribers.size === 0) {
					return;
				}
				let hasOpen = false;
				for (const client of newTopic.subscribers) {
					if (client.readyState === client.OPEN) {
						hasOpen = true;
						break;
					}
				}
				if (!hasOpen) {
					return;
				}
				newTopic.isPolling = true;
				try {
					let payload: string;
					if (meta.appName === "dokploy" && !meta.serviceId) {
						const stat = await getHostSystemStats();
						const data = await recordAdvancedStats(stat, meta.appName, true);
						payload = JSON.stringify({ data });
					} else {
						const filter = {
							status: ["running"],
							...(meta.appType === "application" && {
								label: [`com.docker.swarm.service.name=${meta.appName}`],
							}),
							...(meta.appType === "stack" && {
								label: [
									`com.docker.swarm.task.name=${meta.appName}`,
									...(meta.serviceAppName
										? [`com.docker.stack.namespace=${meta.serviceAppName}`]
										: []),
								],
							}),
							...(meta.appType === "docker-compose" && {
								name: [`^/${meta.appName}$`],
								...(meta.serviceAppName && {
									label: [`com.docker.compose.project=${meta.serviceAppName}`],
								}),
							}),
						};

						const containers = await docker.listContainers({
							filters: JSON.stringify(filter),
						});

						const container =
							meta.appType === "docker-compose"
								? containers.find(
										(c) => !c.Names || c.Names.includes(`/${meta.appName}`),
									)
								: containers[0];
						if (container?.State !== "running") {
							const remoteNode = await findRemoteSwarmNode(
								meta.appName,
								meta.appType,
							);
							const reason = remoteNode
								? `Container running on remote node "${remoteNode}"`.slice(
										0,
										123,
									)
								: "Container not running";
							for (const client of newTopic.subscribers) {
								if (client.readyState === client.OPEN) {
									try {
										client.close(4000, reason);
									} catch {}
								}
							}
							return;
						}
						const { stdout, stderr } = await execAsync(
							`docker stats ${container.Id} --no-stream --format '{"BlockIO":"{{.BlockIO}}","CPUPerc":"{{.CPUPerc}}","Container":"{{.Container}}","ID":"{{.ID}}","MemPerc":"{{.MemPerc}}","MemUsage":"{{.MemUsage}}","Name":"{{.Name}}","NetIO":"{{.NetIO}}"}'`,
							{ timeout: 10_000 },
						);
						if (stderr) {
							console.error("Docker stats error:", stderr);
							return;
						}
						const stat = JSON.parse(stdout);
						const data = await recordAdvancedStats(stat, meta.appName, false);
						payload = JSON.stringify({ data });
					}

					for (const client of newTopic.subscribers) {
						if (
							client.readyState === client.OPEN &&
							(client.bufferedAmount ?? 0) < MAX_WS_BUFFERED_BYTES
						) {
							client.send(payload);
						}
					}
				} catch (error) {
					const msg =
						error instanceof Error ? error.message : String(error ?? "error");
					for (const client of newTopic.subscribers) {
						if (client.readyState === client.OPEN) {
							try {
								client.close(4000, `Error: ${msg}`.slice(0, 123));
							} catch {}
						}
					}
				} finally {
					newTopic.isPolling = false;
				}
			}, 1300),
		};
		activeStatsTopics.set(topicKey, newTopic);
		topic = newTopic;
	}

	wsAliveState.set(ws, true);
	ws.on("pong", () => {
		wsAliveState.set(ws, true);
	});
	topic.subscribers.add(ws);
	const currentTopic = topic;
	let unsubscribed = false;
	ws.on("close", () => {
		if (unsubscribed) return;
		unsubscribed = true;
		currentTopic.subscribers.delete(ws);
		if (currentTopic.subscribers.size === 0) {
			clearInterval(currentTopic.intervalId);
			clearInterval(currentTopic.heartbeatId);
			if (activeStatsTopics.get(topicKey) === currentTopic) {
				activeStatsTopics.delete(topicKey);
			}
		}
	});
};
