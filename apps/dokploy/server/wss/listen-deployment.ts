import { spawn } from "node:child_process";
import type http from "node:http";
import {
	findDeploymentByLogPath,
	findServerById,
	getAccessibleServerIds,
	IS_CLOUD,
	validateRequest,
} from "@dokploy/server";
import { encodeBase64 } from "@dokploy/server/utils/docker/utils";
import { readValidDirectory } from "@dokploy/server/wss/utils";
import { Client, type ClientChannel } from "ssh2";
import { WebSocketServer } from "ws";
import { assertDeploymentAccess } from "../api/utils/deployment-access";
import { hasPlanOverWss, isSignInBlockedOverWss } from "./plan";
import {
	auditWssConnection,
	handleWssConnection,
	isAllowedWssOrigin,
	markUpgradeHandled,
	parseWssRequestUrl,
	rejectUpgrade,
	SSH_KEEPALIVE_CONFIG,
} from "./utils";

export const setupDeploymentLogsWebSocketServer = (
	server: http.Server<typeof http.IncomingMessage, typeof http.ServerResponse>,
) => {
	const wssTerm = new WebSocketServer({
		noServer: true,
		path: "/listen-deployment",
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
		if (pathname === "/listen-deployment") {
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

	handleWssConnection(wssTerm, "listen-deployment", async (ws, req) => {
		const url = parseWssRequestUrl(req);
		if (!url) {
			ws.close(1008, "Invalid request URL");
			return;
		}
		const logPath = url.searchParams.get("logPath");
		const serverId = url.searchParams.get("serverId");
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

		// Client may have disconnected during the await; a later close handler would never fire.
		if (ws.readyState !== ws.OPEN) {
			return;
		}

		// Generate unique connection ID for tracking
		const connectionId = `deployment-logs-${Date.now()}-${Math.random().toString(36).substring(7)}`;
		if (!logPath) {
			console.log(`[${connectionId}] logPath no provided`);
			ws.close(4000, "logPath no provided");
			return;
		}

		if (!readValidDirectory(logPath, serverId)) {
			ws.close(4000, "Invalid log path");
			return;
		}

		if (!user || !session) {
			ws.close();
			return;
		}

		let deployment: Awaited<ReturnType<typeof findDeploymentByLogPath>>;
		try {
			const ctxLike = {
				user: { id: user.id },
				session: { activeOrganizationId: session.activeOrganizationId },
			} as Parameters<typeof assertDeploymentAccess>[0];
			deployment = await findDeploymentByLogPath(logPath);
			await assertDeploymentAccess(ctxLike, deployment, "read");
		} catch {
			ws.close(4003, "Not authorized");
			return;
		}

		if (ws.readyState !== ws.OPEN) {
			return;
		}

		// Pin remote SSH log streaming to the deployment's actual host server (preventing
		// arbitrary cross-server file reads via a caller-supplied serverId).
		if (serverId) {
			const resolvedExpectedServerId =
				deployment?.buildServerId ??
				deployment?.application?.buildServerId ??
				deployment?.application?.serverId ??
				deployment?.compose?.serverId ??
				deployment?.previewDeployment?.application?.buildServerId ??
				deployment?.previewDeployment?.application?.serverId ??
				deployment?.schedule?.serverId ??
				undefined;
			if (
				resolvedExpectedServerId !== undefined &&
				resolvedExpectedServerId !== serverId
			) {
				ws.close(4003, "Not authorized");
				return;
			}
			// If deployment does not carry an explicit server binding (e.g. backup/volumeBackup),
			// ensure the caller is explicitly authorized for the requested remote server.
			if (
				resolvedExpectedServerId === undefined &&
				session.activeOrganizationId &&
				typeof getAccessibleServerIds === "function"
			) {
				const accessible = await getAccessibleServerIds({
					userId: user.id,
					activeOrganizationId: session.activeOrganizationId,
				});
				if (!accessible.has(serverId)) {
					ws.close(4003, "Not authorized");
					return;
				}
			}
		}

		if (ws.readyState !== ws.OPEN) {
			return;
		}

		const sendBounded = (chunk: string) => {
			if (ws.readyState === ws.OPEN && (ws.bufferedAmount ?? 0) < 2_000_000) {
				ws.send(chunk);
			}
		};

		let tailProcess: ReturnType<typeof spawn> | null = null;
		let sshClient: Client | null = null;
		let sshStream: ClientChannel | null = null;
		let sshDestroyTimer: ReturnType<typeof setTimeout> | null = null;
		let closed = false;

		// `killed` is set once a signal is sent, not when the process exits.
		const isTailRunning = () =>
			tailProcess !== null &&
			tailProcess.exitCode === null &&
			tailProcess.signalCode === null;

		const stopTailProcess = () => {
			if (!isTailRunning()) {
				return;
			}
			tailProcess!.kill("SIGTERM");
			// Force kill after a timeout if it doesn't terminate
			setTimeout(() => {
				if (isTailRunning()) {
					tailProcess!.kill("SIGKILL");
				}
			}, 1000);
		};

		const clearSshDestroyTimer = () => {
			if (sshDestroyTimer) {
				clearTimeout(sshDestroyTimer);
				sshDestroyTimer = null;
			}
		};

		const closeSshSession = () => {
			closed = true;
			if (sshStream) {
				try {
					sshStream.signal?.("TERM");
				} catch {}
				try {
					sshStream.close();
				} catch {}
				sshStream = null;
			}
			if (sshClient) {
				const clientRef = sshClient;
				try {
					clientRef.end();
				} catch {}
				if (!sshDestroyTimer) {
					sshDestroyTimer = setTimeout(() => {
						sshDestroyTimer = null;
						try {
							clientRef.destroy?.();
						} catch {}
					}, 1000);
				}
			}
		};

		try {
			if (serverId) {
				const server = await findServerById(serverId);

				if (ws.readyState !== ws.OPEN) {
					return;
				}

				if (server.organizationId !== session.activeOrganizationId) {
					ws.close();
					return;
				}

				if (!server.sshKeyId) {
					ws.close();
					return;
				}

				sshClient = new Client();
				ws.once("close", closeSshSession);
				sshClient
					.on("close", () => {
						clearSshDestroyTimer();
						if (ws.readyState === ws.OPEN) {
							ws.close();
						}
					})
					.on("ready", () => {
						if (closed || ws.readyState !== ws.OPEN) {
							closeSshSession();
							return;
						}
						const encodedPath = encodeBase64(logPath);
						const command = `tail -n +1 -f "$(echo '${encodedPath}' | base64 -d)"`;

						sshClient!.exec(command, { pty: true }, (err, stream) => {
							if (err) {
								closeSshSession();
								ws.close();
								return;
							}
							if (closed || ws.readyState !== ws.OPEN) {
								sshStream = stream;
								closeSshSession();
								return;
							}
							sshStream = stream;
							stream
								.on("close", () => {
									sshStream = null;
									clearSshDestroyTimer();
									sshClient?.end();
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
						clearSshDestroyTimer();
						if (ws.readyState === ws.OPEN) {
							sendBounded(`SSH error: ${err.message}`);
							ws.close();
						}
						if (sshClient) {
							sshClient.end();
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
					ws.send("This feature is not available in the cloud version.");
					ws.close();
					return;
				}
				tailProcess = spawn("tail", ["-n", "+1", "-f", logPath]);

				const stdout = tailProcess.stdout;
				const stderr = tailProcess.stderr;

				if (stdout) {
					stdout.on("data", (data) => {
						sendBounded(data.toString());
					});
				}

				if (stderr) {
					stderr.on("data", (data) => {
						sendBounded(new Error(`tail error: ${data.toString()}`).message);
					});
				}

				tailProcess.on("close", () => {
					ws.close();
				});

				tailProcess.on("error", () => {
					if (ws.readyState === ws.OPEN) {
						ws.close();
					}
				});

				ws.on("close", stopTailProcess);
			}
		} catch (error) {
			// Clean up resources on error
			stopTailProcess();
			closeSshSession();
			if (ws.readyState === ws.OPEN) {
				// @ts-expect-error
				const errorMessage = error?.message as unknown as string;
				ws.send(errorMessage || "An error occurred");
				ws.close();
			}
		}
	});
};
