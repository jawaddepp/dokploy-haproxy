import type http from "node:http";
import {
	type AuditStreamEvent,
	emitAuditEvent,
	execInSandbox,
	findAccessibleSandbox,
	redactAuditValue,
	requestAuditFields,
	validateRequest,
} from "@dokploy/server";
import { checkPermission } from "@dokploy/server/services/permission";
import { type RawData, type WebSocket, WebSocketServer } from "ws";
import { z } from "zod";
import { apiExecSandbox, SANDBOX_DEFAULTS } from "@/server/db/schema";
import { hasPlanOverWss, isSignInBlockedOverWss } from "./plan";
import {
	auditWssConnection,
	handleWssConnection,
	isAllowedWssOrigin,
	isUpgradeHandled,
	markUpgradeHandled,
	parseWssRequestUrl,
	rawDataToUtf8,
	rejectUpgrade,
} from "./utils";

const MAX_PENDING_MESSAGES = 16;
const MAX_PENDING_BYTES = 64 * 1024;

const rawDataByteLength = (raw: RawData): number => {
	if (Buffer.isBuffer(raw)) return raw.byteLength;
	if (Array.isArray(raw)) {
		return raw.reduce((total, chunk) => total + chunk.byteLength, 0);
	}
	return raw.byteLength;
};

const execMessage = apiExecSandbox.omit({ sandboxId: true }).extend({
	type: z.literal("exec"),
});

type ServerMessage =
	| { type: "ready"; sandboxId: string }
	| { type: "stdout"; data: string }
	| { type: "stderr"; data: string }
	| { type: "exit"; exitCode: number; timedOut: boolean }
	| { type: "error"; message: string };

const MAX_SANDBOX_WS_BUFFERED_BYTES = 2_000_000;

const send = (ws: WebSocket, message: ServerMessage) => {
	if (ws.readyState !== ws.OPEN) return;
	if (
		(message.type === "stdout" || message.type === "stderr") &&
		ws.bufferedAmount >= MAX_SANDBOX_WS_BUFFERED_BYTES
	) {
		return;
	}
	ws.send(JSON.stringify(message));
};

export const setupSandboxExecWebSocketServer = (
	server: http.Server<typeof http.IncomingMessage, typeof http.ServerResponse>,
) => {
	const wss = new WebSocketServer({
		noServer: true,
		path: "/sandbox-exec",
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
		if (url.pathname === "/sandbox-exec") {
			markUpgradeHandled(socket);
			if (socket.listenerCount("error") === 0) {
				socket.on("error", () => {});
			}
			if (!isAllowedWssOrigin(req)) {
				rejectUpgrade(socket, 403, "Forbidden");
				return;
			}
			wss.handleUpgrade(req, socket, head, (ws) => {
				wss.emit("connection", ws, req);
			});
		}
	});

	handleWssConnection(wss, "sandbox-exec", async (ws, req) => {
		const url = parseWssRequestUrl(req);
		if (!url) {
			ws.close(1008, "Invalid request URL");
			return;
		}
		const sandboxId = url.searchParams.get("sandboxId");
		if (!sandboxId) {
			ws.close(4000, "sandboxId not provided");
			return;
		}

		let running = false;
		const authorize = async (bypassCache = false) => {
			const { user, session } = await validateRequest(req, { bypassCache });
			if (!user || !session?.activeOrganizationId) return null;
			if (!(await hasPlanOverWss(user, session))) return null;
			if (isSignInBlockedOverWss(session)) return null;
			const organizationId = session.activeOrganizationId;
			try {
				await checkPermission(
					{
						user: { id: user.id },
						session: { activeOrganizationId: organizationId },
					},
					{ sandbox: ["create"] },
				);
				const sandbox = await findAccessibleSandbox(sandboxId, {
					userId: user.id,
					activeOrganizationId: organizationId,
				});
				return { sandbox, user, session };
			} catch {
				return null;
			}
		};
		const handle = async (raw: RawData) => {
			let parsed: z.infer<typeof execMessage>;
			try {
				parsed = execMessage.parse(JSON.parse(rawDataToUtf8(raw)));
			} catch (error) {
				send(ws, {
					type: "error",
					message: error instanceof Error ? error.message : "Invalid message",
				});
				return;
			}
			if (running) {
				send(ws, { type: "error", message: "A command is already running" });
				return;
			}
			running = true;
			let startedAt = Date.now();
			let execAudit: AuditStreamEvent | undefined;
			try {
				const access = await authorize(true);
				if (!access) {
					// Access was revoked mid-session; the connection events carry the actor.
					emitAuditEvent({
						source: "wss",
						path: "/sandbox-exec",
						type: "exec",
						action: "start",
						ok: false,
						errorCode: "403",
						input: redactAuditValue({ sandboxId, ...parsed }),
						...requestAuditFields(req, null, null),
					});
					ws.close(4003, "Not authorized");
					return;
				}
				if (ws.readyState !== ws.OPEN) {
					return;
				}
				const { sandbox } = access;
				execAudit = {
					source: "wss",
					path: "/sandbox-exec",
					type: "exec",
					input: redactAuditValue({ sandboxId, ...parsed }),
					...requestAuditFields(req, access.session, access.user),
				};
				emitAuditEvent({ ...execAudit, action: "start" });
				startedAt = Date.now();
				const result = await execInSandbox(sandbox, {
					cmd: parsed.cmd,
					cwd: parsed.cwd,
					env: parsed.env,
					timeoutMs: parsed.timeoutMs ?? SANDBOX_DEFAULTS.execTimeoutMs,
					onStdout: (data) => send(ws, { type: "stdout", data }),
					onStderr: (data) => send(ws, { type: "stderr", data }),
				});
				const ok = result.exitCode === 0 && !result.timedOut;
				emitAuditEvent({
					...execAudit,
					action: "end",
					ok,
					errorCode: ok
						? undefined
						: result.timedOut
							? "timeout"
							: String(result.exitCode),
					durationMs: Date.now() - startedAt,
					metadata: { exitCode: result.exitCode, timedOut: result.timedOut },
				});
				send(ws, {
					type: "exit",
					exitCode: result.exitCode,
					timedOut: result.timedOut,
				});
			} catch (error) {
				if (execAudit) {
					emitAuditEvent({
						...execAudit,
						action: "end",
						ok: false,
						errorCode: "error",
						durationMs: Date.now() - startedAt,
					});
				}
				send(ws, {
					type: "error",
					message: error instanceof Error ? error.message : String(error),
				});
			} finally {
				running = false;
			}
		};

		let authorized = false;
		const pending: RawData[] = [];
		let pendingBytes = 0;
		ws.once("close", () => {
			pending.length = 0;
			pendingBytes = 0;
		});
		ws.on("message", (raw) => {
			if (!authorized) {
				const size = rawDataByteLength(raw);
				if (
					pending.length >= MAX_PENDING_MESSAGES ||
					pendingBytes + size > MAX_PENDING_BYTES
				) {
					pending.length = 0;
					pendingBytes = 0;
					ws.close(1008, "Too many pending messages");
					return;
				}
				pendingBytes += size;
				pending.push(raw);
				return;
			}
			void handle(raw);
		});

		const access = await authorize();
		auditWssConnection(ws, req, access ?? {});
		if (!access) {
			pending.length = 0;
			pendingBytes = 0;
			ws.close(4003, "Not authorized");
			return;
		}
		if (ws.readyState !== ws.OPEN) {
			pending.length = 0;
			pendingBytes = 0;
			return;
		}

		authorized = true;
		send(ws, { type: "ready", sandboxId });
		pendingBytes = 0;
		for (const raw of pending.splice(0)) {
			void handle(raw);
		}
	});
};
