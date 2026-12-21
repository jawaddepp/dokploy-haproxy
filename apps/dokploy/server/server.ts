import "./env";
import { AsyncLocalStorage } from "node:async_hooks";
import http from "node:http";
import path from "node:path";
import { pathToFileURL } from "node:url";
import {
	createDefaultMiddlewares,
	createDefaultServerTraefikConfig,
	createDefaultTraefikConfig,
	getPublicWhitelabelingConfig,
	IS_CLOUD,
	initCancelDeployments,
	initCronJobs,
	initEnterpriseBackupCronJobs,
	initializeNetwork,
	initSchedules,
	initVolumeBackupsCronJobs,
	keepTraefikServiceConnected,
	reloadTraefikDynamicConfig,
	restoreBackupTraefik,
	sendDokployRestartNotifications,
	setupDirectories,
} from "@dokploy/server";
import { betterAuthSecret } from "@dokploy/server/lib/auth-secret";
import type { ViteDevServer } from "vite";
import { auditHttpRequest } from "@/server/utils/http-audit";
import { initInactiveAccountsJob } from "@/server/utils/inactive-accounts";
import { initOnboardingEmailJobs } from "@/server/utils/onboarding-emails";
import { setupDockerContainerLogsWebSocketServer } from "@/server/wss/docker-container-logs";
import { setupDockerContainerTerminalWebSocketServer } from "@/server/wss/docker-container-terminal";
import { setupDockerStatsMonitoringSocketServer } from "@/server/wss/docker-stats";
import { setupDrawerLogsWebSocketServer } from "@/server/wss/drawer-logs";
import { setupDeploymentLogsWebSocketServer } from "@/server/wss/listen-deployment";
import { setupSandboxExecWebSocketServer } from "@/server/wss/sandbox-exec";
import { setupTerminalWebSocketServer } from "@/server/wss/terminal";
import { isUpgradeHandled, rejectUpgrade } from "@/server/wss/utils";
import packageInfo from "../package.json";
import {
	DOCUMENT_PROPS_ENDPOINT,
	type DocumentProps,
} from "../src/lib/endpoints";
import {
	createEntryGate,
	installEntryGateOnUpgrade,
	resolveEntryPath,
} from "./entry-gate";
import { sendJson } from "./http";
import { createStartBridge } from "./start-bridge";
import { createStaticHandler } from "./static";

const PORT = Number.parseInt(process.env.PORT || "3000", 10);
const HOST = process.env.HOST || "0.0.0.0";
const isProd = process.env.NODE_ENV === "production";
const isHeadless = process.env.DOKPLOY_HEADLESS === "true";

const SECURITY_HEADERS: Record<string, string> = {
	"X-Frame-Options": "DENY",
	"Content-Security-Policy":
		"frame-ancestors 'none'; base-uri 'self'; object-src 'none'",
	"Permissions-Policy": "camera=(), microphone=(), geolocation=()",
	"X-Permitted-Cross-Domain-Policies": "none",
	"Cross-Origin-Opener-Policy": "same-origin",
	"X-Content-Type-Options": "nosniff",
	"Referrer-Policy": "strict-origin-when-cross-origin",
};

if (isProd && !IS_CLOUD) {
	setupDirectories();
	createDefaultTraefikConfig();
	createDefaultServerTraefikConfig();
	console.log("✅ initialization complete");
}

type ApiRoute = () => Promise<{
	default: (
		req: http.IncomingMessage,
		res: http.ServerResponse,
		param: string,
	) => unknown;
}>;

const staticApiRoutes: Record<string, ApiRoute> = {
	"/api/health": () => import("./routes/health"),
	"/api/deploy/github": () => import("./routes/deploy/github"),
	"/api/stripe/webhook": () => import("./routes/stripe/webhook"),
	"/api/providers/github/setup": () =>
		import("./routes/providers/github/setup"),
	"/api/providers/github/webhook": () =>
		import("./routes/providers/github/webhook"),
	"/api/providers/gitlab/authorize": () =>
		import("./routes/providers/gitlab/authorize"),
	"/api/providers/gitlab/callback": () =>
		import("./routes/providers/gitlab/callback"),
	"/api/providers/gitea/authorize": () =>
		import("./routes/providers/gitea/authorize"),
	"/api/providers/gitea/callback": () =>
		import("./routes/providers/gitea/callback"),
};

const canonicalizeApiPathname = (pathname: string): string | null => {
	let segments: string[];
	try {
		segments = pathname.split("/").filter(Boolean).map(decodeURIComponent);
	} catch {
		return null;
	}
	if (
		segments.some(
			(seg) =>
				seg === "." ||
				seg === ".." ||
				/[/?#\\\x00-\x1f\x7f]/.test(seg),
		)
	) {
		return null;
	}
	return `/${segments.join("/")}`;
};

const resolveSafeAuthority = (rawHost: string | undefined): string | null => {
	if (rawHost === undefined) return null;
	const trimmed = rawHost.trim();
	if (!trimmed || /[\s\x00-\x1f\x7f]/.test(trimmed)) return null;
	try {
		const parsed = new URL(`http://${trimmed}`);
		if (
			parsed.pathname !== "/" ||
			parsed.search !== "" ||
			parsed.hash !== "" ||
			parsed.username !== "" ||
			parsed.password !== ""
		) {
			return null;
		}
		return parsed.host;
	} catch {
		return null;
	}
};

const findApiRoute = (canonicalPathname: string): [ApiRoute, string] | null => {
	const segments = canonicalPathname.split("/").filter(Boolean);
	const [, first, second, third] = segments;
	const staticRoute = staticApiRoutes[canonicalPathname];
	if (staticRoute) return [staticRoute, ""];
	if (first === "auth" && segments.length >= 3) {
		return [() => import("./routes/auth"), ""];
	}
	if (first === "trpc" && second && segments.length === 3) {
		return [() => import("./routes/trpc"), second];
	}
	if (
		first === "deploy" &&
		second === "compose" &&
		third &&
		segments.length === 4
	) {
		return [() => import("./routes/deploy/compose"), third];
	}
	if (first === "deploy" && second && segments.length === 3) {
		return [() => import("./routes/deploy/refresh-token"), second];
	}
	if (first === "connect" && second && segments.length === 3) {
		return [() => import("./routes/connect"), second];
	}
	// Everything else under /api is the OpenAPI REST surface.
	if (segments.length >= 2) {
		return [() => import("./routes/openapi"), segments.slice(1).join("/")];
	}
	return null;
};

const isLoopback = (req: http.IncomingMessage) => {
	const address = req.socket.remoteAddress ?? "";
	return (
		address === "127.0.0.1" ||
		address === "::1" ||
		address === "::ffff:127.0.0.1"
	);
};

type DocumentData = Omit<DocumentProps, "baseUrl">;

declare global {
	// Shared with the whitelabeling router, which clears it when branding changes.
	var __SETTINGS_CACHE: { data: DocumentData; expiresAt: number } | null;
	// Set by server/dev.mjs, which loads this file through Vite.
	var __DOKPLOY_DEV: { server: http.Server; vite: ViteDevServer } | undefined;
}

const getDevServer = () => {
	if (!globalThis.__DOKPLOY_DEV) {
		throw new Error(
			"In development start Dokploy with `pnpm dev` (server/dev.mjs).",
		);
	}
	return globalThis.__DOKPLOY_DEV;
};

// Mirrors _document.getInitialProps, including its 1 minute cache.
const getDocumentProps = async (
	req: http.IncomingMessage,
): Promise<DocumentProps> => {
	const host = resolveSafeAuthority(req.headers.host) ?? "localhost:3000";
	const rawProto = req.headers["x-forwarded-proto"];
	const firstProto = (Array.isArray(rawProto) ? rawProto[0] : rawProto)
		?.split(",")[0]
		?.trim()
		.toLowerCase();
	const protocol = firstProto === "https" ? "https" : "http";
	const baseUrl = `${protocol}://${host}`;

	const cache = globalThis.__SETTINGS_CACHE;
	if (cache && cache.expiresAt > Date.now() && cache.data) {
		return { ...cache.data, baseUrl };
	}

	const data: DocumentData = {
		appName: null,
		appDescription: null,
		ogImageUrl: null,
		faviconHref: null,
		faviconLightHref: null,
		customCss: null,
	};
	try {
		const config = await getPublicWhitelabelingConfig();
		if (config) {
			data.appName = config.appName;
			data.appDescription = config.appDescription;
			data.ogImageUrl = config.ogImageUrl;
			// A raw "<" could close the <style> block; "\3C " is the same character to CSS.
			data.customCss = config.customCss
				? config.customCss.replace(/</g, "\\3C ")
				: null;
			data.faviconHref = config.faviconUrl || null;
			data.faviconLightHref = config.faviconLightUrl || null;
		}
	} catch {}
	globalThis.__SETTINGS_CACHE = { data, expiresAt: Date.now() + 60 * 1000 };
	return { ...data, baseUrl };
};

const handleApi = async (
	req: http.IncomingMessage,
	res: http.ServerResponse,
	url: URL,
	canonicalPathname: string,
) => {
	// SSR requests reach us directly over loopback without forwarding headers; restore the browser-facing host safely.
	const forwardedHost = req.headers["x-forwarded-host"];
	if (
		isLoopback(req) &&
		!req.headers["x-forwarded-for"] &&
		typeof forwardedHost === "string"
	) {
		const safeForwardedHost = resolveSafeAuthority(
			forwardedHost.split(",")[0]?.trim(),
		);
		if (safeForwardedHost) {
			req.headers.host = safeForwardedHost;
		}
	}
	if (canonicalPathname === DOCUMENT_PROPS_ENDPOINT) {
		return sendJson(res, 200, await getDocumentProps(req));
	}
	const route = findApiRoute(canonicalPathname);
	if (!route) {
		return sendJson(res, 404, { error: "Not Found" });
	}
	const [load, param] = route;
	await (await load()).default(req, res, param);
};

const createUiHandler = async () => {
	const { appRouter } = await import("@/server/api/root");
	const { createTRPCContext } = await import("@/server/api/trpc");
	const ssrRequest = new AsyncLocalStorage<{
		req: http.IncomingMessage;
		res: http.ServerResponse;
	}>();
	const currentRequest = () => {
		const store = ssrRequest.getStore();
		if (!store) throw new Error("No request is being rendered");
		return store;
	};
	globalThis.__DOKPLOY_SSR_API = {
		router: appRouter,
		createContext: () => createTRPCContext(currentRequest() as never),
		documentProps: () => getDocumentProps(currentRequest().req),
	};
	if (!isProd) {
		const { vite } = getDevServer();
		return (req: http.IncomingMessage, res: http.ServerResponse) =>
			ssrRequest.run({ req, res }, () => vite.middlewares(req, res));
	}
	const clientDir = path.resolve(import.meta.dirname, "../dist/client");
	const serverEntry = path.resolve(
		import.meta.dirname,
		"../dist/server/server.js",
	);
	const serveStatic = createStaticHandler(clientDir);
	const entry = await import(
		/* @vite-ignore */ pathToFileURL(serverEntry).href
	);
	const bridge = createStartBridge(entry.default);
	return async (
		req: http.IncomingMessage,
		res: http.ServerResponse,
		url: URL,
	) => {
		if (await serveStatic(req, res, url)) {
			return;
		}
		await ssrRequest.run({ req, res }, () => bridge(req, res, url));
	};
};

const main = async () => {
	console.log("Running DokployVersion: ", packageInfo.version);
	let handleUi: Awaited<ReturnType<typeof createUiHandler>>;

	const entryGate = createEntryGate({
		entryPath: resolveEntryPath(),
		secret: betterAuthSecret,
	});
	if (entryGate.enabled) {
		console.log(
			"🔒 Stealth Entry Gate enabled (panel accessible only via secret entry path)",
		);
	}

	const server = isProd ? http.createServer() : getDevServer().server;
	// Exceed HAProxy's backend pool idle timeout (20s) to eliminate keep-alive FIN races.
	server.keepAliveTimeout = 65_000;
	server.headersTimeout = 66_000;
	server.on(
		"request",
		async (req: http.IncomingMessage, res: http.ServerResponse) => {
			try {
				const rawTarget = req.url ?? "/";
				const rejectBadTarget = () => {
					if (entryGate.enabled) {
						res.writeHead(404, {
							"Content-Type": "text/plain; charset=utf-8",
							"Content-Length": "9",
							"Cache-Control": "no-store",
							"X-Robots-Tag": "noindex, nofollow",
						});
						res.end("Not Found");
					} else {
						res.writeHead(400, { "content-type": "text/plain" });
						res.end("Bad Request");
					}
				};
				// Reject protocol-relative (`//host/path`), backslash (`/\host/path`), and non-origin-form targets
				// so routing and HTTP audit logging always observe one canonical pathname.
				if (
					!rawTarget.startsWith("/") ||
					rawTarget.startsWith("//") ||
					rawTarget.startsWith("/\\")
				) {
					rejectBadTarget();
					return;
				}
				let url: URL;
				try {
					url = new URL(rawTarget, "http://localhost");
				} catch {
					rejectBadTarget();
					return;
				}
				if (entryGate.handleRequest(req, res, url, isLoopback(req))) {
					return;
				}
				const isApiPath =
					url.pathname === "/api" || url.pathname.startsWith("/api/");
				const canonicalApiPath = isApiPath
					? canonicalizeApiPathname(url.pathname)
					: null;
				if (isApiPath && !canonicalApiPath) {
					rejectBadTarget();
					return;
				}
				auditHttpRequest(req, res, canonicalApiPath ?? url.pathname);
				for (const [key, value] of Object.entries(SECURITY_HEADERS)) {
					res.setHeader(key, value);
				}
				if (canonicalApiPath) {
					await handleApi(req, res, url, canonicalApiPath);
					return;
				}
				await handleUi(req, res, url);
			} catch (error) {
				console.error("Request error", error);
				if (!res.headersSent) {
					res.writeHead(500, { "content-type": "text/plain" });
					res.end("Internal Server Error");
				} else if (!res.writableEnded && !res.destroyed) {
					res.destroy();
				}
			}
		},
	);

	installEntryGateOnUpgrade(server, entryGate);

	setupDrawerLogsWebSocketServer(server);
	setupDeploymentLogsWebSocketServer(server);
	setupDockerContainerLogsWebSocketServer(server);
	setupDockerContainerTerminalWebSocketServer(server);
	setupTerminalWebSocketServer(server);
	setupSandboxExecWebSocketServer(server);
	if (!IS_CLOUD) {
		setupDockerStatsMonitoringSocketServer(server);
	}
	if (isProd) {
		server.on("upgrade", (_req, socket) => {
			if (!isUpgradeHandled(socket) && !socket.destroyed) {
				rejectUpgrade(socket, 404, "Not Found");
			}
		});
	}
	handleUi = isHeadless
		? (_req: http.IncomingMessage, res: http.ServerResponse) =>
				sendJson(res, 404, {
					error: "Not Found",
					message: "Dokploy is running headless: only /api is served.",
				})
		: await createUiHandler();

	server.on("error", (error) => {
		console.error("Dokploy server error", error);
		process.exit(1);
	});
	server.listen(PORT, HOST);
	console.log(`Server Started on: http://${HOST}:${PORT}`);

	if (isProd && !IS_CLOUD) {
		createDefaultMiddlewares();
		await initializeNetwork();
		await restoreBackupTraefik().catch((error) => {
			console.error("Failed to restore backup proxy container", error);
		});
		void keepTraefikServiceConnected();
		reloadTraefikDynamicConfig();
		await initCronJobs();
		await initSchedules();
		await initCancelDeployments();
		await initVolumeBackupsCronJobs();
		await sendDokployRestartNotifications();
	}
	await initEnterpriseBackupCronJobs();
	if (IS_CLOUD) {
		initOnboardingEmailJobs();
		initInactiveAccountsJob();
		const { initCloudServerCrons } = await import(
			"@/server/utils/cloud-server-billing"
		);
		initCloudServerCrons();
	}
	if (!IS_CLOUD) {
		console.log("Starting Deployment Worker");
		const { startDeploymentWorker } = await import(
			"@/server/queues/queueSetup"
		);
		await startDeploymentWorker();
	}

	let shuttingDown = false;
	const gracefulShutdown = async (signal: string) => {
		if (shuttingDown) return;
		shuttingDown = true;
		console.log(`Received ${signal} — draining Dokploy server cleanly...`);
		const forceExit = setTimeout(() => {
			console.error("Graceful shutdown timed out; forcing exit");
			process.exit(1);
		}, 20_000);
		forceExit.unref?.();

		// Close idle keep-alive sockets immediately, then wait up to 8s for active requests/WS
		// before forcibly closing remaining connections so queue + Postgres drain reliably within 20s.
		server.closeIdleConnections?.();
		await new Promise<void>((resolve) => {
			let settled = false;
			const done = () => {
				if (settled) return;
				settled = true;
				clearTimeout(closeTimeout);
				resolve();
			};
			const closeTimeout = setTimeout(() => {
				server.closeAllConnections?.();
				done();
			}, 8_000);
			closeTimeout.unref?.();
			server.close(() => done());
		}).catch(() => {});

		if (!IS_CLOUD) {
			try {
				const { myQueue } = await import("@/server/queues/queueSetup");
				await myQueue.close();
			} catch (error) {
				console.error("Error draining deployment queue:", error);
			}
		}

		try {
			const { closeDb } = await import("@dokploy/server/db");
			await closeDb(5);
		} catch (error) {
			console.error("Error closing PostgreSQL pool:", error);
		}

		clearTimeout(forceExit);
		process.exit(0);
	};

	process.once("SIGTERM", () => void gracefulShutdown("SIGTERM"));
	process.once("SIGINT", () => void gracefulShutdown("SIGINT"));
};

main().catch((error) => {
	console.error("Failed to start the Dokploy server", error);
	process.exit(1);
});
