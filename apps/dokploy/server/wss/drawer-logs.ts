import type http from "node:http";
import { validateRequest } from "@dokploy/server/lib/auth";
import { TRPCError } from "@trpc/server";
import { applyWSSHandler } from "@trpc/server/adapters/ws";
import { WebSocketServer } from "ws";
import { appRouter } from "../api/root";
import { createTRPCContext } from "../api/trpc";
import { hasPlanOverWss, isSignInBlockedOverWss } from "./plan";
import {
	auditWssConnection,
	isAllowedWssOrigin,
	isUpgradeHandled,
	markUpgradeHandled,
	parseWssRequestUrl,
	rejectUpgrade,
} from "./utils";

export const setupDrawerLogsWebSocketServer = (
	server: http.Server<typeof http.IncomingMessage, typeof http.ServerResponse>,
) => {
	const wssTerm = new WebSocketServer({
		noServer: true,
		path: "/drawer-logs",
		maxPayload: 2 * 1024 * 1024,
	});

	// Set up tRPC WebSocket handler with fail-closed authenticated context.
	applyWSSHandler({
		wss: wssTerm,
		router: appRouter,
		createContext: (async (opts: any) => {
			const ctx = await createTRPCContext(opts);
			if (!ctx.user || !ctx.session) {
				throw new TRPCError({ code: "UNAUTHORIZED" });
			}
			return ctx;
		}) as any,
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
		if (pathname !== "/drawer-logs") {
			return;
		}

		markUpgradeHandled(socket);
		if (socket.listenerCount("error") === 0) {
			socket.on("error", () => {});
		}
		if (!isAllowedWssOrigin(req)) {
			rejectUpgrade(socket, 403, "Forbidden");
			return;
		}

		// Authenticate and check plan/sign-in gates BEFORE completing the WebSocket upgrade
		// so unauthenticated clients can never reach applyWSSHandler during an async race.
		void (async () => {
			try {
				const { user, session } = await validateRequest(req);
				if (!user || !session) {
					rejectUpgrade(socket, 401, "Unauthorized");
					return;
				}
				if (
					!(await hasPlanOverWss(user, session)) ||
					isSignInBlockedOverWss(session)
				) {
					rejectUpgrade(socket, 403, "Forbidden");
					return;
				}
				if (socket.destroyed) {
					return;
				}
				wssTerm.handleUpgrade(req, socket, head, function done(ws) {
					ws.on("error", (error) => {
						console.error("[wss:drawer-logs] socket error:", error);
					});
					auditWssConnection(ws, req, { user, session });
					wssTerm.emit("connection", ws, req);
				});
			} catch (error) {
				console.error("[wss:drawer-logs] upgrade authentication error:", error);
				rejectUpgrade(socket, 500, "Internal Server Error");
			}
		})();
	});
};
