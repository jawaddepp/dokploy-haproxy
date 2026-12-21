import type { IncomingMessage, ServerResponse } from "node:http";
import { Readable, Transform } from "node:stream";
import { pipeline } from "node:stream/promises";

const MAX_START_BODY_BYTES = 10 * 1024 * 1024;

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
			const method = (req.method ?? "GET").toUpperCase();
			const hasBody = method !== "GET" && method !== "HEAD";
			let bodyLimiter: Transform | null = null;
			let bodyLimitTripped = false;
			let onReqError: ((err: Error) => void) | null = null;
			let onReqAborted: (() => void) | null = null;

			if (hasBody) {
				const rawLen = req.headers["content-length"];
				const lenStr = (Array.isArray(rawLen) ? rawLen[0] : rawLen)?.trim();
				if (lenStr && /^\d+$/.test(lenStr)) {
					const declared = Number.parseInt(lenStr, 10);
					if (Number.isFinite(declared) && declared > MAX_START_BODY_BYTES) {
						if (!res.headersSent) {
							res.writeHead(413, {
								"content-type": "text/plain",
								connection: "close",
							});
							res.once("finish", () => {
								if (!req.destroyed) req.destroy();
							});
							res.end("Payload too large");
						}
						return;
					}
				}
				let streamedBytes = 0;
				bodyLimiter = new Transform({
					transform(chunk, _encoding, callback) {
						const size = Buffer.isBuffer(chunk)
							? chunk.byteLength
							: Buffer.byteLength(chunk);
						streamedBytes += size;
						if (streamedBytes > MAX_START_BODY_BYTES) {
							if (!bodyLimitTripped) {
								bodyLimitTripped = true;
								req.unpipe(bodyLimiter!);
								req.pause();
								abortController.abort();
								if (!res.headersSent) {
									res.writeHead(413, {
										"content-type": "text/plain",
										connection: "close",
									});
									res.once("finish", () => {
										if (!req.destroyed) req.destroy();
									});
									res.end("Payload too large");
									const timer = setTimeout(() => {
										if (!req.destroyed) req.destroy();
									}, 100);
									timer.unref?.();
								} else if (!req.destroyed) {
									req.destroy();
								}
							}
							callback(new Error("Payload too large"));
							return;
						}
						callback(null, chunk);
					},
				});
				onReqError = (err: Error) => {
					if (bodyLimiter && !bodyLimiter.destroyed) bodyLimiter.destroy(err);
				};
				onReqAborted = () => {
					if (bodyLimiter && !bodyLimiter.destroyed) bodyLimiter.destroy();
				};
				req.once("error", onReqError);
				req.once("aborted", onReqAborted);
				req.pipe(bodyLimiter);
			}

			try {
				const request = new Request(url, {
					method,
					headers,
					signal: abortController.signal,
					...(hasBody && bodyLimiter
						? {
								body: Readable.toWeb(bodyLimiter) as unknown as ReadableStream,
								duplex: "half",
							}
						: {}),
				} as RequestInit);

				let response: Response;
				try {
					response = await handler.fetch(request);
				} catch (error) {
					if (bodyLimitTripped || abortController.signal.aborted || res.destroyed) {
						return;
					}
					throw error;
				}
				if (
					bodyLimitTripped ||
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
				if (onReqError) req.off("error", onReqError);
				if (onReqAborted) req.off("aborted", onReqAborted);
				if (bodyLimiter) {
					req.unpipe(bodyLimiter);
					if (!bodyLimiter.destroyed) bodyLimiter.destroy();
				}
			}
		} finally {
			res.off("close", onClientClose);
		}
	};
};
