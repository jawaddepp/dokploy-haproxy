import crypto from "node:crypto";
import fs from "node:fs";
import type http from "node:http";
import type { Duplex } from "node:stream";
import { isHttpsRequest } from "@/lib/secure-cookies";

export const ENTRY_GATE_COOKIE_NAME = "__dokploy_gate";

const VALID_ENTRY_PATH_RE = /^[A-Za-z0-9._~-]{8,128}$/;

const RESERVED_ENTRY_SEGMENTS = new Set([
	"api",
	"assets",
	"dashboard",
	"register",
	"login",
	"logout",
	"swagger",
	"invitation",
	"accept-invitation",
	"reset-password",
	"send-reset-password",
	"sign-in-requirement",
	"ownership-transfer",
	"drawer-logs",
	"docker-container-logs",
	"docker-container-terminal",
	"docker-stats",
	"terminal",
	"listen-deployment",
	"sandbox-exec",
	".well-known",
]);

export interface EntryGate {
	enabled: boolean;
	entryPath: string | null;
	cookieName: string;
	cookieValue: string | null;
	handleRequest: (
		req: http.IncomingMessage,
		res: http.ServerResponse,
		url: URL,
		isLoopback: boolean,
	) => boolean;
	isUpgradeAllowed: (req: http.IncomingMessage) => boolean;
}

export const normalizeEntryPath = (raw: string): string =>
	raw.trim().replace(/^\/+|\/+$/g, "");

export const validateEntryPath = (raw: string): string => {
	const normalized = normalizeEntryPath(raw);
	if (!VALID_ENTRY_PATH_RE.test(normalized)) {
		throw new Error(
			"Invalid DOKPLOY_ENTRY_PATH: must be 8-128 URL-safe single-segment characters ([A-Za-z0-9._~-]).",
		);
	}
	if (RESERVED_ENTRY_SEGMENTS.has(normalized.toLowerCase())) {
		throw new Error(
			`Invalid DOKPLOY_ENTRY_PATH: "${normalized}" is a reserved route segment.`,
		);
	}
	return normalized;
};

export const resolveEntryPath = (
	env: Record<string, string | undefined> = process.env,
): string | null => {
	const direct = env.DOKPLOY_ENTRY_PATH?.trim();
	if (direct) {
		return validateEntryPath(direct);
	}
	const filePath = env.DOKPLOY_ENTRY_PATH_FILE?.trim();
	if (filePath) {
		let fileContent: string;
		try {
			fileContent = fs.readFileSync(filePath, "utf8").trim();
		} catch (error) {
			throw new Error(
				`Cannot read DOKPLOY_ENTRY_PATH_FILE at "${filePath}": ${error instanceof Error ? error.message : String(error)}`,
			);
		}
		if (!fileContent) {
			throw new Error(`DOKPLOY_ENTRY_PATH_FILE at "${filePath}" is empty.`);
		}
		return validateEntryPath(fileContent);
	}
	return null;
};

const safeEqual = (a: string, b: string): boolean => {
	const bufA = Buffer.from(a, "utf8");
	const bufB = Buffer.from(b, "utf8");
	if (bufA.length !== bufB.length) {
		// Compare against self to keep work constant before returning false.
		crypto.timingSafeEqual(bufA, bufA);
		return false;
	}
	return crypto.timingSafeEqual(bufA, bufB);
};

const extractCookieValues = (
	cookieHeader: string | string[] | undefined,
	name: string,
): string[] => {
	if (!cookieHeader) return [];
	const raw = Array.isArray(cookieHeader)
		? cookieHeader.join("; ")
		: cookieHeader;
	const values: string[] = [];
	for (const part of raw.split(";")) {
		const idx = part.indexOf("=");
		if (idx <= 0) continue;
		const key = part.slice(0, idx).trim();
		if (key === name) {
			const val = part.slice(idx + 1).trim();
			if (val) values.push(val);
		}
	}
	return values;
};

const VALID_DEPLOY_WEBHOOK_RE =
	/^\/api\/deploy\/(?:compose\/)?(?!\.{1,2}$)[A-Za-z0-9._~-]+$/;

const computeGateToken = (secret: string, entryPath: string): string => {
	const payload = `dokploy-entry-gate:v1:${entryPath}`;
	const bunCrypto = (
		globalThis as unknown as {
			Bun?: {
				CryptoHasher?: new (
					algorithm: string,
					key: string,
				) => {
					update: (data: string) => { digest: (enc: "base64url") => string };
				};
			};
		}
	).Bun?.CryptoHasher;
	if (bunCrypto) {
		return new bunCrypto("sha256", secret).update(payload).digest("base64url");
	}
	return crypto
		.createHmac("sha256", secret)
		.update(payload)
		.digest("base64url");
};

const isWebhookBypass = (
	method: string,
	pathname: string,
	allowWebhooks: boolean,
): boolean => {
	if (!allowWebhooks || method !== "POST") return false;
	if (
		pathname === "/api/deploy/github" ||
		pathname === "/api/providers/github/webhook" ||
		pathname === "/api/stripe/webhook"
	) {
		return true;
	}
	// Per-app/compose random refresh-token deploy webhooks
	if (VALID_DEPLOY_WEBHOOK_RE.test(pathname)) {
		return true;
	}
	return false;
};

const isLoopbackHealthBypass = (
	req: http.IncomingMessage,
	isLoopback: boolean,
	pathname: string,
): boolean => {
	if (!isLoopback) return false;
	// Never bypass the stealth gate if the request arrived via a local reverse proxy forwarding remote traffic.
	if (
		req.headers["x-forwarded-for"] ||
		req.headers.forwarded ||
		req.headers["cf-connecting-ip"]
	) {
		return false;
	}
	return pathname === "/api/health" || pathname === "/api/trpc/settings.health";
};

const sendStealthNotFound = (
	req: http.IncomingMessage,
	res: http.ServerResponse,
) => {
	res.writeHead(404, {
		"Content-Type": "text/plain; charset=utf-8",
		"Content-Length": "9",
		"Cache-Control": "no-store",
		"X-Robots-Tag": "noindex, nofollow",
	});
	if ((req.method ?? "GET").toUpperCase() === "HEAD") {
		res.end();
	} else {
		res.end("Not Found");
	}
};

export const createEntryGate = (options: {
	entryPath: string | null;
	secret: string;
	allowWebhooks?: boolean;
}): EntryGate => {
	const allowWebhooks =
		options.allowWebhooks ??
		process.env.DOKPLOY_ENTRY_ALLOW_WEBHOOKS === "true";
	if (!options.entryPath) {
		return {
			enabled: false,
			entryPath: null,
			cookieName: ENTRY_GATE_COOKIE_NAME,
			cookieValue: null,
			handleRequest: () => false,
			isUpgradeAllowed: () => true,
		};
	}

	const entryPath = validateEntryPath(options.entryPath);
	const expectedPath = `/${entryPath}`;
	const expectedPathSlash = `/${entryPath}/`;
	const cookieValue = computeGateToken(options.secret, entryPath);

	const hasValidCookie = (req: http.IncomingMessage): boolean => {
		const presented = extractCookieValues(
			req.headers.cookie,
			ENTRY_GATE_COOKIE_NAME,
		);
		if (presented.length === 0) return false;
		let matched = false;
		for (const candidate of presented) {
			if (safeEqual(candidate, cookieValue)) {
				matched = true;
			}
		}
		return matched;
	};

	return {
		enabled: true,
		entryPath,
		cookieName: ENTRY_GATE_COOKIE_NAME,
		cookieValue,
		handleRequest: (req, res, url, isLoopback) => {
			const method = (req.method ?? "GET").toUpperCase();
			const pathname = url.pathname;

			const matchesEntry =
				safeEqual(pathname, expectedPath) ||
				safeEqual(pathname, expectedPathSlash);
			if (matchesEntry) {
				if (method !== "GET" && method !== "HEAD") {
					sendStealthNotFound(req, res);
					return true;
				}
				const secureAttr = isHttpsRequest(req.headers["x-forwarded-proto"])
					? "; Secure"
					: "";
				res.writeHead(302, {
					Location: "/",
					"Set-Cookie": `${ENTRY_GATE_COOKIE_NAME}=${cookieValue}; Path=/; Max-Age=2592000; HttpOnly; SameSite=Lax${secureAttr}`,
					"Cache-Control": "no-store, no-cache, must-revalidate, private",
					Pragma: "no-cache",
					"Referrer-Policy": "no-referrer",
					"X-Robots-Tag": "noindex, nofollow",
				});
				res.end();
				return true;
			}

			if (isLoopbackHealthBypass(req, isLoopback, pathname)) {
				return false;
			}

			if (isWebhookBypass(method, pathname, allowWebhooks)) {
				return false;
			}

			if (hasValidCookie(req)) {
				return false;
			}

			sendStealthNotFound(req, res);
			return true;
		},
		isUpgradeAllowed: (req) => hasValidCookie(req),
	};
};

const installedUpgradeGateServers = new WeakSet<http.Server>();

export const installEntryGateOnUpgrade = (
	server: http.Server,
	gate: EntryGate,
) => {
	if (!gate.enabled || installedUpgradeGateServers.has(server)) return;
	installedUpgradeGateServers.add(server);
	const originalEmit = server.emit.bind(server) as (
		event: string | symbol,
		...args: unknown[]
	) => boolean;
	server.emit = ((event: string | symbol, ...args: unknown[]) => {
		if (event === "upgrade") {
			const req = args[0] as http.IncomingMessage | undefined;
			const socket = args[1] as Duplex | undefined;
			if (!req || !gate.isUpgradeAllowed(req)) {
				if (socket && !socket.destroyed) {
					if (socket.listenerCount("error") === 0) {
						socket.on("error", () => {});
					}
					const payload =
						"HTTP/1.1 404 Not Found\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: 9\r\nConnection: close\r\n\r\nNot Found";
					if (socket.writable) {
						socket.end(payload);
						const timer = setTimeout(() => {
							if (!socket.destroyed) socket.destroy();
						}, 200);
						timer.unref();
					} else {
						socket.destroy();
					}
				}
				return true;
			}
		}
		return originalEmit(event, ...args);
	}) as typeof server.emit;
};
