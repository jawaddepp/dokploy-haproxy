import type { IncomingMessage, ServerResponse } from "node:http";
import { Readable } from "node:stream";
import { pipeline } from "node:stream/promises";

interface FetchHandler {
	fetch: (request: Request) => Response | Promise<Response>;
}

const HOP_BY_HOP_RESPONSE_HEADERS = new Set([
	"connection",
	"keep-alive",
	"proxy-authenticate",
	"proxy-authorization",
	"te",
	"trailer",
	"transfer-encoding",
	"upgrade",
]);

const resolveSafeAuthority = (rawHost: string | undefined): string | null => {
	if (rawHost === undefined) return "localhost";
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

export const createStartBridge = (handler: FetchHandler) => {
	return async (
		req: IncomingMessage,
		res: ServerResponse,
		parsedUrl?: URL,
	) => {
		const authority = resolveSafeAuthority(req.headers.host);
		if (!authority) {
			if (!res.headersSent) {
				res.writeHead(400, { "content-type": "text/plain" });
			}
			res.end("Bad Request");
			return;
		}
		const rawProto = req.headers["x-forwarded-proto"];
		const firstProto = (Array.isArray(rawProto) ? rawProto[0] : rawProto)
			?.split(",")[0]
			?.trim()
			.toLowerCase();
		const scheme = firstProto === "https" ? "https" : "http";
		const pathAndQuery = parsedUrl
			? `${parsedUrl.pathname}${parsedUrl.search}`
			: (req.url ?? "/");
		const url = `${scheme}://${authority}${pathAndQuery}`;
		const headers = new Headers();
		for (const [key, value] of Object.entries(req.headers)) {
			if (value === undefined) continue;
			if (Array.isArray(value)) {
				for (const item of value) headers.append(key, item);
			} else {
				headers.set(key, value);
			}
		}
		const abortController = new AbortController();
		const onClientClose = () => {
			if (!res.writableEnded) {
				abortController.abort();
			}
		};
		// Listen only on res.close: req emits "close" once its request body finishes reading,
		// which would prematurely abort POST/PUT/PATCH/DELETE handlers before a response is sent.
		res.once("close", onClientClose);

		try {
			const method = req.method ?? "GET";
			const hasBody = method !== "GET" && method !== "HEAD";
			const request = new Request(url, {
				method,
				headers,
				signal: abortController.signal,
				...(hasBody
					? {
							body: Readable.toWeb(req) as unknown as ReadableStream,
							duplex: "half",
						}
					: {}),
			} as RequestInit);

			let response: Response;
			try {
				response = await handler.fetch(request);
			} catch (error) {
				if (abortController.signal.aborted || res.destroyed) {
					return;
				}
				throw error;
			}
			if (
				abortController.signal.aborted ||
				res.destroyed ||
				res.writableEnded ||
				res.closed
			) {
				void response.body?.cancel().catch(() => {});
				return;
			}

			const outHeaders: Record<string, string | string[]> = {};
			response.headers.forEach((value, key) => {
				const lk = key.toLowerCase();
				if (lk === "set-cookie" || HOP_BY_HOP_RESPONSE_HEADERS.has(lk)) return;
				outHeaders[key] = value;
			});
			const newCookies = response.headers.getSetCookie();
			const existingCookies = res.getHeader("set-cookie");
			const mergedCookies: string[] = [];
			if (typeof existingCookies === "string") {
				mergedCookies.push(existingCookies);
			} else if (Array.isArray(existingCookies)) {
				for (const c of existingCookies) mergedCookies.push(String(c));
			}
			for (const c of newCookies) mergedCookies.push(c);
			if (mergedCookies.length > 0) {
				outHeaders["set-cookie"] = mergedCookies;
			}

			res.writeHead(response.status, outHeaders);
			if (response.body) {
				const stream = Readable.fromWeb(response.body as never);
				const onStreamClose = () => {
					if (!stream.destroyed) stream.destroy();
				};
				res.once("close", onStreamClose);
				try {
					await pipeline(stream, res);
				} catch {
					if (!res.destroyed) res.destroy();
				} finally {
					res.off("close", onStreamClose);
				}
			} else {
				res.end();
			}
		} finally {
			res.off("close", onClientClose);
		}
	};
};
