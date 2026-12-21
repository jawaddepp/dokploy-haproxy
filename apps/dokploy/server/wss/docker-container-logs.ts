import type http from "node:http";
import { findServerById, IS_CLOUD, validateRequest } from "@dokploy/server";
import { Client } from "ssh2";
import { WebSocketServer } from "ws";
import { canAccessDockerOverWss } from "./authorize";
import { spawnPty } from "./bun-pty";
import { containerBelongsToService } from "./container-ownership";
import { hasPlanOverWss, isSignInBlockedOverWss } from "./plan";
import {
	auditWssConnection,
	getShell,
	handleWssConnection,
	isAllowedWssOrigin,
	isValidContainerId,
	isValidSearch,
	isValidSince,
	isValidTail,
	markUpgradeHandled,
	parseWssRequestUrl,
	rejectUpgrade,
	SSH_KEEPALIVE_CONFIG,
} from "./utils";

export const setupDockerContainerLogsWebSocketServer = (
	server: http.Server<typeof http.IncomingMessage, typeof http.ServerResponse>,
) => {
	const wssTerm = new WebSocketServer({
		noServer: true,
		path: "/docker-container-logs",
	});

	server.on("upgrade", (req, socket, head) => {
		const url = parseWssRequestUrl(req);
		if (!url) {
			rejectUpgrade(socket, 400, "Bad Request");
			return;
		}
		const { pathname } = url;

		if (pathname === "/_next/webpack-hmr") {
			return;
		}
		if (pathname === "/docker-container-logs") {
			markUpgradeHandled(socket);
			if (!isAllowedWssOrigin(req)) {
				rejectUpgrade(socket, 403, "Forbidden");
				return;
			}
			wssTerm.handleUpgrade(req, socket, head, function done(ws) {
				wssTerm.emit("connection", ws, req);
			});
		}
	});

	handleWssConnection(wssTerm, "docker-container-logs", async (ws, req) => {
		const url = parseWssRequestUrl(req);
		if (!url) {
			ws.close(1008, "Invalid request URL");
			return;
		}
		const containerId = url.searchParams.get("containerId");
		const tail = url.searchParams.get("tail") ?? "100";
		const search = url.searchParams.get("search") ?? "";
		const since = url.searchParams.get("since") ?? "all";
		const serverId = url.searchParams.get("serverId");
		const runType = url.searchParams.get("runType");
		const serviceId = url.searchParams.get("serviceId");
		// the browser can leave while the checks below run, so listen first
		let closed = false;
		let stopLogs = () => {};
		ws.once("close", () => {
			closed = true;
			stopLogs();
		});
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

		if (!containerId) {
			ws.close(4000, "containerId no provided");
			return;
		}

		// Security: Validate containerId to prevent command injection
		if (!isValidContainerId(containerId)) {
			ws.close(4000, "Invalid container ID format");
			return;
		}

		if (!isValidTail(tail)) {
			ws.close(4000, "Invalid tail parameter");
			return;
		}

		if (!isValidSince(since)) {
			ws.close(4000, "Invalid since parameter");
			return;
		}

		if (search !== "" && !isValidSearch(search)) {
			ws.close(4000, "Invalid search parameter");
			return;
		}

		if (!user || !session) {
			ws.close();
			return;
		}

		if (!(await canAccessDockerOverWss(user, session, serverId, serviceId))) {
			ws.close(4003, "Not authorized");
			return;
		}
		if (
			serviceId &&
			!(await containerBelongsToService(
				serviceId,
				containerId,
				serverId,
				runType,
			))
		) {
			ws.close(4003, "Not authorized");
			return;
		}

		if (closed) return;

		// Set up keep-alive ping mechanism to prevent timeout
		// Send ping every 45 seconds to keep connection alive
		const pingInterval = setInterval(() => {
			if (ws.readyState === ws.OPEN) {
				ws.ping();
			}
		}, 45000); // 45 seconds
		stopLogs = () => clearInterval(pingInterval);
		const sendBounded = (chunk: string) => {
			if (ws.readyState === ws.OPEN && ws.bufferedAmount < 2_000_000) {
				ws.send(chunk);
			}
		};
		try {
			if (serverId) {
				const server = await findServerById(serverId);
				if (closed) return;

				if (server.organizationId !== session.activeOrganizationId) {
					clearInterval(pingInterval);
					ws.close();
					return;
				}

				if (!server.sshKeyId) {
					clearInterval(pingInterval);
					ws.close(4000, "No SSH key configured");
					return;
				}
				const client = new Client();
				let destroyTimer: ReturnType<typeof setTimeout> | null = null;
				const clearDestroyTimer = () => {
					if (destroyTimer) {
						clearTimeout(destroyTimer);
						destroyTimer = null;
					}
				};
				stopLogs = () => {
					clearInterval(pingInterval);
					try {
						client.end();
					} catch {}
					if (!destroyTimer) {
						destroyTimer = setTimeout(() => {
							destroyTimer = null;
							try {
								client.destroy?.();
							} catch {}
						}, 1000);
					}
				};
				client
					.once("close", () => {
						clearInterval(pingInterval);
						clearDestroyTimer();
						if (ws.readyState === ws.OPEN) {
							ws.close();
						}
					})
					.once("ready", () => {
						if (closed || ws.readyState !== ws.OPEN) {
							stopLogs();
							return;
						}
						const baseCommand = `docker ${runType === "swarm" ? "service" : "container"} logs --timestamps ${
							runType === "swarm" ? "--raw" : ""
						} --tail ${tail} ${
							since === "all" ? "" : `--since ${since}`
						} --follow ${containerId}`;
						const escapedSearch = search ? search.replace(/'/g, "'\\''") : "";
						const command = search
							? `${baseCommand} 2>&1 | grep --line-buffered -iF -- '${escapedSearch}'`
							: baseCommand;
						// Use pty: true to ensure the remote process receives SIGHUP when SSH connection closes
						// This is crucial for terminating docker logs processes when the connection is closed
						client.exec(command, { pty: true }, (err, stream) => {
							if (err) {
								console.error("Execution error:", err);
								clearInterval(pingInterval);
								clearDestroyTimer();
								ws.close();
								client.end();
								return;
							}
							if (closed || ws.readyState !== ws.OPEN) {
								try {
									stream.close();
								} catch {}
								stopLogs();
								return;
							}
							stream
								.on("close", () => {
									clearInterval(pingInterval);
									clearDestroyTimer();
									client.end();
									ws.close();
								})
								.on("data", (data: string) => {
									sendBounded(data.toString());
								})
								.stderr.on("data", (data) => {
									sendBounded(data.toString());
								});
						});
					})
					.on("error", (err) => {
						console.error("SSH connection error:", err);
						sendBounded(`SSH error: ${err.message}`);
						clearInterval(pingInterval);
						clearDestroyTimer();
						ws.close(); // Cierra el WebSocket si hay un error con SSH
						client.end();
					})
					.connect({
						...SSH_KEEPALIVE_CONFIG,
						host: server.ipAddress,
						port: server.port,
						username: server.username,
						privateKey: server.sshKey?.privateKey,
					});
			} else {
				if (IS_CLOUD) {
					clearInterval(pingInterval);
					ws.send("This feature is not available in the cloud version.");
					ws.close();
					return;
				}
				const shell = getShell();
				const baseCommand = `docker ${runType === "swarm" ? "service" : "container"} logs --timestamps ${
					runType === "swarm" ? "--raw" : ""
				} --tail ${tail} ${
					since === "all" ? "" : `--since ${since}`
				} --follow ${containerId}`;
				const escapedSearch = search ? search.replace(/'/g, "'\\''") : "";
				const command = search
					? `${baseCommand} 2>&1 | grep -iF -- '${escapedSearch}'`
					: baseCommand;
				const ptyProcess = spawnPty(shell, ["-c", command], {
					name: "xterm-256color",
					cwd: process.env.HOME,
					env: process.env,
					cols: 80,
					rows: 30,
				});

				ptyProcess.onData((data) => {
					sendBounded(data);
				});
				ptyProcess.onExit(() => {
					clearInterval(pingInterval);
					if (ws.readyState === ws.OPEN) {
						ws.close();
					}
				});
				stopLogs = () => {
					clearInterval(pingInterval);
					ptyProcess.kill();
				};
				ws.on("message", (message) => {
					try {
						let command: string | Buffer[] | Buffer | ArrayBuffer;
						if (Buffer.isBuffer(message)) {
							command = message.toString("utf8");
						} else {
							command = message;
						}
						ptyProcess.write(command.toString());
					} catch (error) {
						// @ts-expect-error
						const errorMessage = error?.message as unknown as string;
						sendBounded(errorMessage);
					}
				});
			}
		} catch (error) {
			clearInterval(pingInterval);
			// @ts-expect-error
			const errorMessage = error?.message as unknown as string;
			if (ws.readyState === ws.OPEN) {
				ws.send(errorMessage);
				ws.close();
			}
		}
	});
};
