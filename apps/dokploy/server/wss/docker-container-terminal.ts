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
	handleWssConnection,
	isAllowedWssOrigin,
	isUpgradeHandled,
	isValidContainerId,
	isValidShell,
	markUpgradeHandled,
	parseResizeMessage,
	parseTerminalSize,
	parseWssRequestUrl,
	rejectUpgrade,
	SSH_KEEPALIVE_CONFIG,
} from "./utils";

export const setupDockerContainerTerminalWebSocketServer = (
	server: http.Server<typeof http.IncomingMessage, typeof http.ServerResponse>,
) => {
	const wssTerm = new WebSocketServer({
		noServer: true,
		path: "/docker-container-terminal",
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
		if (pathname === "/docker-container-terminal") {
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

	handleWssConnection(wssTerm, "docker-container-terminal", async (ws, req) => {
		const safeSend = (data: string) => {
			if (ws.readyState === ws.OPEN) {
				ws.send(data);
			}
		};
		const url = parseWssRequestUrl(req);
		if (!url) {
			ws.close(1008, "Invalid request URL");
			return;
		}
		const containerId = url.searchParams.get("containerId");
		const activeWay = url.searchParams.get("activeWay");
		const serverId = url.searchParams.get("serverId");
		const serviceId = url.searchParams.get("serviceId");
		const { cols, rows } = parseTerminalSize(
			url.searchParams.get("cols"),
			url.searchParams.get("rows"),
		);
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
			ws.close(4000, "containerId not provided");
			return;
		}

		// Security: Validate containerId to prevent command injection
		if (!isValidContainerId(containerId)) {
			ws.close(4000, "Invalid container ID format");
			return;
		}

		// Security: Validate shell to prevent command injection
		if (activeWay && !isValidShell(activeWay)) {
			ws.close(4000, "Invalid shell specified");
			return;
		}

		// Default to 'sh' if no shell specified
		const shell = activeWay || "sh";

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
			!(await containerBelongsToService(serviceId, containerId, serverId))
		) {
			ws.close(4003, "Not authorized");
			return;
		}
		try {
			if (serverId) {
				const server = await findServerById(serverId);

				if (server.organizationId !== session.activeOrganizationId) {
					ws.close();
					return;
				}

				if (!server.sshKeyId) {
					safeSend("No SSH key available for this server\n");
					ws.close(4000, "No SSH key configured");
					return;
				}

				if (ws.readyState !== ws.OPEN) return;

				const conn = new Client();
				ws.once("close", () => conn.destroy());
				conn
					.once("ready", () => {
						if (ws.readyState !== ws.OPEN) {
							conn.destroy();
							return;
						}
						// Use array-style arguments to prevent shell injection
						const dockerCommand = [
							"docker",
							"exec",
							"-it",
							"-w",
							"/",
							containerId,
							shell,
						].join(" ");
						conn.exec(dockerCommand, { pty: { cols, rows } }, (err, stream) => {
							if (err) {
								console.error("SSH exec error:", err);
								ws.close();
								conn.end();
								return;
							}

							stream
								.on("close", (code: number, _signal: string) => {
									safeSend(`\nContainer closed with code: ${code}\n`);
									conn.end();
									ws.close();
								})
								.on("data", (data: string) => {
									safeSend(data.toString());
								})
								.stderr.on("data", (data) => {
									safeSend(data.toString());
									console.error("Error: ", data.toString());
								});

							ws.on("message", (message) => {
								try {
									let command: string | Buffer[] | Buffer | ArrayBuffer;
									if (Buffer.isBuffer(message)) {
										command = message.toString("utf8");
									} else {
										command = message;
									}
									const text = command.toString();
									const resize = parseResizeMessage(text);
									if (resize) {
										stream.setWindow(resize.rows, resize.cols, 0, 0);
										return;
									}
									stream.write(text);
								} catch (error) {
									// @ts-expect-error
									const errorMessage = error?.message as unknown as string;
									safeSend(errorMessage || "Terminal input error");
								}
							});
						});
					})
					.on("error", (err) => {
						if (ws.readyState === ws.OPEN) {
							console.error("SSH connection error:", err);
							ws.send(`SSH error: ${err.message}`);
							ws.close();
						}
						conn.end();
					})
					.once("close", () => {
						if (ws.readyState === ws.OPEN) {
							ws.close();
						}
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
					safeSend("This feature is not available in the cloud version.");
					ws.close();
					return;
				}
				if (ws.readyState !== ws.OPEN) {
					return;
				}
				const ptyProcess = spawnPty(
					"docker",
					["exec", "-it", "-w", "/", containerId, shell],
					{ cols, rows },
				);

				ptyProcess.onData((data) => {
					safeSend(data);
				});
				ptyProcess.onExit(({ exitCode }) => {
					if (ws.readyState === ws.OPEN) {
						ws.send(`\nContainer closed with code: ${exitCode}\n`);
						ws.close();
					}
				});
				ws.once("close", () => {
					ptyProcess.kill();
				});
				ws.on("message", (message) => {
					try {
						let command: string | Buffer[] | Buffer | ArrayBuffer;
						if (Buffer.isBuffer(message)) {
							command = message.toString("utf8");
						} else {
							command = message;
						}
						const text = command.toString();
						const resize = parseResizeMessage(text);
						if (resize) {
							ptyProcess.resize(resize.cols, resize.rows);
							return;
						}
						ptyProcess.write(text);
					} catch (error) {
						// @ts-expect-error
						const errorMessage = error?.message as unknown as string;
						safeSend(errorMessage || "Terminal input error");
					}
				});
			}
		} catch (error) {
			// @ts-expect-error
			const errorMessage = error?.message as unknown as string;
			if (ws.readyState === ws.OPEN) {
				ws.send(errorMessage || "An error occurred");
				ws.close(1011, "Terminal error");
			}
		}
	});
};
