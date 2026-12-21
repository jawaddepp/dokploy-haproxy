import type http from "node:http";
import {
	execAsync,
	findServerById,
	IS_CLOUD,
	validateRequest,
} from "@dokploy/server";
import { Client, type ConnectConfig } from "ssh2";
import { WebSocketServer } from "ws";
import { getDockerHost } from "../utils/docker";
import { canAccessTerminalOverWss } from "./authorize";
import { hasPlanOverWss, isSignInBlockedOverWss } from "./plan";
import {
	auditWssConnection,
	handleWssConnection,
	isAllowedWssOrigin,
	isUpgradeHandled,
	markUpgradeHandled,
	parseResizeMessage,
	parseTerminalSize,
	parseWssRequestUrl,
	rejectUpgrade,
	SSH_KEEPALIVE_CONFIG,
	setupLocalServerSSHKey,
} from "./utils";

const COMMAND_TO_ALLOW_LOCAL_ACCESS = `
# ----------------------------------------
mkdir -p $HOME/.ssh && \\
chmod 700 $HOME/.ssh && \\
touch $HOME/.ssh/authorized_keys && \\
chmod 600 $HOME/.ssh/authorized_keys && \\
cat /etc/dokploy/ssh/auto_generated-dokploy-local.pub >> $HOME/.ssh/authorized_keys && \\
echo "✓ Dokploy SSH key added successfully. Reopen the terminal in Dokploy to reconnect."
# ----------------------------------------`;

const COMMAND_TO_GRANT_PERMISSION_ACCESS = `
# ----------------------------------------
sudo chown -R $USER:$USER /etc/dokploy/ssh
# ----------------------------------------
`;

export const getPublicIpWithFallback = async () => {
	// @ts-ignore
	let ip = null;
	try {
		ip = await (await import("public-ip")).publicIpv4();
	} catch (error) {
		console.log(
			"Error to obtain public IPv4 address, falling back to IPv6",
			// @ts-ignore
			error.message,
		);
		try {
			ip = await (await import("public-ip")).publicIpv6();
		} catch (error) {
			// @ts-ignore
			console.error("Error to obtain public IPv6 address", error.message);
			ip = null;
		}
	}
	return ip;
};

export const getLocalServerIp = async () => {
	try {
		const command = `ip addr show | grep -E "inet (192\.168\.|10\.|172\.1[6-9]\.|172\.2[0-9]\.|172\.3[0-1]\.)" | head -n1 | awk '{print $2}' | cut -d/ -f1`;
		const { stdout } = await execAsync(command);
		const ip = stdout.trim();
		return (
			ip ||
			"We were unable to obtain the local server IP, please use your private IP address"
		);
	} catch (error) {
		console.error("Error to obtain local server IP", error);
		return "We were unable to obtain the local server IP, please use your private IP address";
	}
};

export const setupTerminalWebSocketServer = (
	server: http.Server<typeof http.IncomingMessage, typeof http.ServerResponse>,
) => {
	const wssTerm = new WebSocketServer({
		noServer: true,
		path: "/terminal",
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
		if (pathname === "/terminal") {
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

	handleWssConnection(wssTerm, "terminal", async (ws, req) => {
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
		const serverId = url.searchParams.get("serverId");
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
		if (!user || !session || !serverId) {
			ws.close();
			return;
		}

		if (!(await canAccessTerminalOverWss(user, session, serverId))) {
			ws.close(4003, "Not authorized");
			return;
		}

		let connectionDetails: ConnectConfig = {};

		const isLocalServer = serverId === "local";

		if (isLocalServer) {
			if (IS_CLOUD) {
				safeSend("This feature is not available in the cloud version.");
				ws.close();
				return;
			}
			const port = Number(url.searchParams.get("port"));
			const username = url.searchParams.get("username");

			if (
				!Number.isInteger(port) ||
				port < 1 ||
				port > 65535 ||
				!username
			) {
				ws.close();
				return;
			}

			try {
				safeSend("Setting up private SSH key...\n");
				const privateKey = await setupLocalServerSSHKey();

				if (!privateKey) {
					ws.close();
					return;
				}

				const dockerHost = await getDockerHost();

				safeSend(`Found Docker host: ${dockerHost}\n`);

				connectionDetails = {
					host: dockerHost,
					port,
					username,
					privateKey,
				};
			} catch (error) {
				console.error(`Error setting up private SSH key: ${error}`);
				safeSend(`Error setting up private SSH key: ${error}\n`);

				if (
					error instanceof Error &&
					error.message.includes("Permission denied")
				) {
					safeSend(
						`Please run the following command on your server to grant permission access and then reopen this window to reconnect:${COMMAND_TO_GRANT_PERMISSION_ACCESS}`,
					);
				}

				ws.close();
				return;
			}
		} else {
			const server = await findServerById(serverId);

			if (!server) {
				ws.close();
				return;
			}

			if (server.organizationId !== session.activeOrganizationId) {
				ws.close();
				return;
			}

			const { ipAddress: host, port, username, sshKey, sshKeyId } = server;

			if (!sshKeyId) {
				safeSend("No SSH key available for this server\n");
				ws.close(4000, "No SSH key configured");
				return;
			}

			connectionDetails = {
				host,
				port,
				username,
				privateKey: sshKey?.privateKey,
			};
		}

		if (ws.readyState !== ws.OPEN) return;

		const conn = new Client();
		ws.once("close", () => conn.destroy());

		safeSend("Connecting...\n");

		conn
			.once("ready", () => {
				if (ws.readyState !== ws.OPEN) {
					conn.destroy();
					return;
				}
				// Clear terminal content once connected
				safeSend("\x1bc");

				conn.shell({ cols, rows }, (err, stream) => {
					if (err) {
						safeSend(`SSH shell error: ${err.message}`);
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
							// @ts-ignore
							const errorMessage = error?.message as unknown as string;
							safeSend(errorMessage || "Terminal input error");
						}
					});
				});
			})
			.on("error", (err) => {
				if (err.level === "client-authentication") {
					if (isLocalServer) {
						safeSend(
							`Authentication failed: Please run the command below on your server to allow access. Make sure to run it as the same user as the one configured in connection settings:${COMMAND_TO_ALLOW_LOCAL_ACCESS}\nAfter running the command, reopen this window to reconnect. This procedure is required only once.`,
						);
					} else {
						safeSend(
							`Authentication failed: Unauthorized private SSH key or username.\n❌  Error: ${err.message} ${err.level}`,
						);
					}
				} else {
					safeSend(`SSH connection error: ${err.message} ❌ `);
				}
				if (ws.readyState === ws.OPEN) {
					ws.close();
				}
				conn.end();
			})
			.once("close", () => {
				if (ws.readyState === ws.OPEN) {
					ws.close();
				}
			})
			.connect({ ...SSH_KEEPALIVE_CONFIG, ...connectionDetails });
	});
};
