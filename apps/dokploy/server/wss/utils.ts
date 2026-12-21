import fs from "node:fs";
import type { IncomingMessage } from "node:http";
import os from "node:os";
import path from "node:path";
import type { Duplex } from "node:stream";
import {
	emitAuditEvent,
	execAsync,
	IS_CLOUD,
	isAuditStreamEnabled,
	paths,
	redactAuditValue,
	requestAuditFields,
} from "@dokploy/server";
import type { RawData, WebSocket, WebSocketServer } from "ws";
import { quote } from "shell-quote";

/**
 * Validates that the container ID matches Docker's expected format.
 * Docker container IDs are 64-character hex strings (or 12-char short form).
 * Also allows container names: alphanumeric, underscores, hyphens, and dots.
 */
export const isValidContainerId = (id: string): boolean => {
	// Match full ID (64 hex chars), short ID (12 hex chars), or container name
	const hexPattern = /^[a-f0-9]{12,64}$/i;
	const namePattern = /^[a-zA-Z0-9][a-zA-Z0-9_.-]*$/;
	return hexPattern.test(id) || (namePattern.test(id) && id.length <= 128);
};

/**
 * Validates the `tail` parameter for docker logs (number of lines, max 10000).
 * Prevents command injection by allowing only digits.
 */
export const isValidTail = (tail: string): boolean => {
	return (
		/^\d+$/.test(tail) &&
		Number.parseInt(tail, 10) <= 10000 &&
		Number.parseInt(tail, 10) >= 0
	);
};

/**
 * Validates the `since` parameter for docker logs: "all" or duration like 5s, 10m, 1h, 2d.
 * Prevents command injection by allowing only a strict format.
 */
export const isValidSince = (since: string): boolean => {
	return since === "all" || /^\d+[smhd]$/.test(since);
};

/**
 * Validates the `search` parameter for log filtering.
 * Search is concatenated into shell commands (SSH path: double quotes; local path: single quotes).
 * Only allow alphanumeric, space, dot, underscore, hyphen to prevent $, `, ', " from enabling command injection.
 * Max length 500.
 */
export const isValidSearch = (search: string): boolean => {
	// Space only (not \s) to reject \n, \r, \t and other control chars
	return /^[a-zA-Z0-9 ._-]{0,500}$/.test(search);
};

/**
 * Validates that the shell is one of the allowed shells.
 */
export const isValidShell = (shell: string): boolean => {
	const allowedShells = [
		"sh",
		"bash",
		"zsh",
		"ash",
		"/bin/sh",
		"/bin/bash",
		"/bin/zsh",
		"/bin/ash",
	];
	return allowedShells.includes(shell);
};

/**
 * Clamps cols/rows read from the client's initial connection query params
 * to a sane range, falling back to the standard 80x24 default.
 */
export const parseTerminalSize = (
	colsParam: string | null,
	rowsParam: string | null,
) => {
	const cols = Number(colsParam);
	const rows = Number(rowsParam);
	return {
		cols: Number.isInteger(cols) && cols > 0 && cols <= 1000 ? cols : 80,
		rows: Number.isInteger(rows) && rows > 0 && rows <= 1000 ? rows : 24,
	};
};

/**
 * Terminal input and resize control messages share the same websocket
 * channel. Resize messages are JSON envelopes; regular keystrokes never
 * start with "{", so this distinguishes them without an extra channel.
 */
export const parseResizeMessage = (data: string) => {
	if (!data.startsWith("{")) return null;
	try {
		const parsed = JSON.parse(data);
		if (
			parsed?.type === "resize" &&
			Number.isInteger(parsed.cols) &&
			Number.isInteger(parsed.rows) &&
			parsed.cols > 0 &&
			parsed.cols <= 1000 &&
			parsed.rows > 0 &&
			parsed.rows <= 1000
		) {
			return { cols: parsed.cols, rows: parsed.rows };
		}
	} catch {
		return null;
	}
	return null;
};

export const getShell = () => {
	if (IS_CLOUD) {
		return "NO_AVAILABLE";
	}
	switch (os.platform()) {
		case "win32":
			return "powershell.exe";
		case "darwin":
			return "zsh";
		default:
			return "bash";
	}
};

export const rawDataToUtf8 = (raw: RawData): string => {
	if (typeof raw === "string") return raw;
	if (Buffer.isBuffer(raw)) return raw.toString("utf8");
	if (Array.isArray(raw)) return Buffer.concat(raw).toString("utf8");
	return Buffer.from(raw).toString("utf8");
};

let pendingLocalKeyGeneration: Promise<string> | null = null;

/** Returns private SSH key for dokploy local server terminal. Uses already created SSH key or generates a new SSH key.
 */
export const setupLocalServerSSHKey = async () => {
	const { SSH_PATH } = paths(true);
	const sshKeyPath = path.join(SSH_PATH, "auto_generated-dokploy-local");

	if (!fs.existsSync(sshKeyPath)) {
		if (!pendingLocalKeyGeneration) {
			pendingLocalKeyGeneration = (async () => {
				if (!fs.existsSync(sshKeyPath)) {
					await execAsync(
						`ssh-keygen -t rsa -b 4096 -f ${quote([sshKeyPath])} -N "" -C "dokploy-local-access"`,
					);
				}
				return fs.readFileSync(sshKeyPath, "utf8");
			})().finally(() => {
				pendingLocalKeyGeneration = null;
			});
		}
		return pendingLocalKeyGeneration;
	}

	const privateKey = fs.readFileSync(sshKeyPath, "utf8");

	return privateKey;
};

export const SSH_KEEPALIVE_CONFIG = {
	readyTimeout: 30_000,
	keepaliveInterval: 15_000,
	keepaliveCountMax: 4,
} as const;

const handledUpgradeSockets = new WeakSet<Duplex>();
const rejectedUpgradeSockets = new WeakSet<Duplex>();

export const markUpgradeHandled = (socket: Duplex) => {
	handledUpgradeSockets.add(socket);
};

export const isUpgradeHandled = (socket: Duplex): boolean =>
	handledUpgradeSockets.has(socket);

export const rejectUpgrade = (
	socket: Duplex,
	statusCode: number,
	reason: string,
) => {
	handledUpgradeSockets.add(socket);
	if (rejectedUpgradeSockets.has(socket)) return;
	rejectedUpgradeSockets.add(socket);
	if (socket.destroyed) return;
	if (socket.listenerCount("error") === 0) {
		socket.on("error", () => {});
	}
	const payload = `HTTP/1.1 ${statusCode} ${reason}\r\nConnection: close\r\nContent-Length: 0\r\n\r\n`;
	if (socket.writable) {
		socket.end(payload);
		const timer = setTimeout(() => {
			if (!socket.destroyed) socket.destroy();
		}, 200);
		timer.unref?.();
	} else {
		socket.destroy();
	}
};

/**
 * Prevents Cross-Site WebSocket Hijacking (CSWSH) on browser upgrades.
 * - If an `Origin` header is present, it must strictly match the canonical request origin
 *   (`x-forwarded-proto` + `Host`).
 * - If `Origin` is absent while `Cookie` is present, fail closed (browsers always send `Origin`
 *   on WebSocket upgrades).
 * - Non-browser clients without `Origin` or `Cookie` (e.g. `x-api-key` or internal test harnesses)
 *   are allowed through to token/session authentication.
 */
export const isAllowedWssOrigin = (req: IncomingMessage): boolean => {
	const rawOrigin = req.headers.origin;
	const origin = (Array.isArray(rawOrigin) ? rawOrigin[0] : rawOrigin)?.trim();
	if (!origin) {
		const rawCookie = req.headers.cookie;
		const hasCookie = Array.isArray(rawCookie)
			? rawCookie.some((c) => c.trim().length > 0)
			: Boolean(rawCookie?.trim());
		return !hasCookie;
	}
	const rawHost = req.headers.host;
	const host = (Array.isArray(rawHost) ? rawHost[0] : rawHost)?.trim();
	if (!host || /[\s/\\@?#\x00-\x1f\x7f]/.test(host)) return false;

	const rawProto = req.headers["x-forwarded-proto"];
	const firstProto = (Array.isArray(rawProto) ? rawProto[0] : rawProto)
		?.split(",")[0]
		?.trim()
		.toLowerCase();
	const proto =
		firstProto === "https" ||
		firstProto === "wss" ||
		Boolean((req.socket as { encrypted?: boolean } | undefined)?.encrypted)
			? "https"
			: "http";

	try {
		const parsedOrigin = new URL(origin);
		if (parsedOrigin.protocol !== "http:" && parsedOrigin.protocol !== "https:") {
			return false;
		}
		const expectedOrigin = new URL(`${proto}://${host}`).origin;
		return parsedOrigin.origin === expectedOrigin;
	} catch {
		return false;
	}
};

/**
 * Safely parses an incoming WebSocket request URL (strict origin-form only)
 * without throwing on malformed request targets or missing/invalid Host headers.
 */
export const parseWssRequestUrl = (req: IncomingMessage): URL | null => {
	const raw = req.url ?? "/";
	if (!raw.startsWith("/") || raw.startsWith("//") || raw.startsWith("/\\")) {
		return null;
	}
	try {
		return new URL(raw, "http://localhost");
	} catch {
		return null;
	}
};

/**
 * Registers an async WebSocket connection handler that prevents unhandled promise
 * rejections from tearing down the server and closes stuck sockets cleanly.
 */
export const handleWssConnection = (
	wss: WebSocketServer,
	label: string,
	handler: (ws: WebSocket, req: IncomingMessage) => Promise<void>,
) => {
	wss.on("connection", (ws, req) => {
		ws.on("error", (error) => {
			console.error(`[wss:${label}] socket error:`, error);
		});
		void Promise.resolve(handler(ws, req)).catch((error) => {
			console.error(`[wss:${label}] unhandled connection error:`, error);
			if (ws.readyState === ws.OPEN || ws.readyState === ws.CONNECTING) {
				try {
					ws.close(1011, "Internal error");
				} catch {
					ws.terminate();
				}
			}
		});
	});
};

// 1000 normal, 1001 going away, 1005 closed without a status code.
const NORMAL_CLOSE_CODES = new Set([1000, 1001, 1005]);

export const auditWssConnection = (
	ws: WebSocket,
	req: IncomingMessage,
	auth: {
		user?: Parameters<typeof requestAuditFields>[2];
		session?: Parameters<typeof requestAuditFields>[1];
	},
) => {
	if (!isAuditStreamEnabled()) return;
	const url = parseWssRequestUrl(req);
	if (!url) return;
	const fields = {
		source: "wss" as const,
		path: url.pathname,
		type: "websocket",
		input: redactAuditValue(Object.fromEntries(url.searchParams)),
		...requestAuditFields(req, auth.session, auth.user),
	};
	const startedAt = Date.now();
	emitAuditEvent({ ...fields, action: "open" });
	const emitClose = (code: number) =>
		emitAuditEvent({
			...fields,
			action: "close",
			ok: Boolean(auth.user) && NORMAL_CLOSE_CODES.has(code),
			errorCode: String(code),
			durationMs: Date.now() - startedAt,
		});
	// The client may have hung up while the request was being validated.
	if (ws.readyState >= ws.CLOSING) {
		emitClose(1006);
		return;
	}
	ws.once("close", emitClose);
};
