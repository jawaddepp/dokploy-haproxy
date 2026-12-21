import type { IncomingMessage, ServerResponse } from "node:http";
import { Transform } from "node:stream";
import { auth } from "@dokploy/server/index";
import { toNodeHandler } from "better-auth/node";
import { isHttpsRequest, secureSetCookie } from "@/lib/secure-cookies";

const handler = toNodeHandler(auth.handler);
const MAX_AUTH_BODY_BYTES = 1 * 1024 * 1024;

const isValidHostHeader = (rawHost: string | undefined): boolean => {
	if (rawHost === undefined) return false;
	const trimmed = rawHost.trim();
	if (!trimmed || /[\s\x00-\x1f\x7f]/.test(trimmed)) return false;
	try {
		const parsed = new URL(`http://${trimmed}`);
		return (
			parsed.pathname === "/" &&
			parsed.search === "" &&
			parsed.hash === "" &&
			parsed.username === "" &&
			parsed.password === ""
		);
	} catch {
		return false;
	}
};

export default async function authHandler(
	req: IncomingMessage,
	res: ServerResponse,
) {
	// Strip HTTP/2 pseudo-header if smuggled over HTTP/1.1 so better-auth never derives URLs from it.
	delete req.headers[":authority"];

	if (req.headers.host === undefined) {
		req.headers.host = "localhost";
	} else if (!isValidHostHeader(req.headers.host)) {
		res.writeHead(400, { "content-type": "text/plain" });
		res.end("Bad Request");
		return;
	}

	const https = isHttpsRequest(req.headers["x-forwarded-proto"]);
	if (req.headers["x-forwarded-proto"] !== undefined) {
		// Normalize comma-separated X-Forwarded-Proto (e.g. "https, http") so better-auth constructs valid URLs.
		req.headers["x-forwarded-proto"] = https ? "https" : "http";
	}

	const method = (req.method ?? "GET").toUpperCase();
	const hasBody = method !== "GET" && method !== "HEAD";
	if (hasBody) {
		const rawLen = req.headers["content-length"];
		const lenStr = (Array.isArray(rawLen) ? rawLen[0] : rawLen)?.trim();
		if (lenStr && /^\d+$/.test(lenStr)) {
			const declared = Number.parseInt(lenStr, 10);
			if (Number.isFinite(declared) && declared > MAX_AUTH_BODY_BYTES) {
				res.writeHead(413, {
					"content-type": "text/plain",
					connection: "close",
				});
				res.once("finish", () => {
					if (!req.destroyed) req.destroy();
				});
				res.end("Payload too large");
				return;
			}
		}
	}

	if (https) {
		const setHeader = res.setHeader.bind(res);
		res.setHeader = (name, value) =>
			String(name).toLowerCase() === "set-cookie"
				? setHeader(name, secureSetCookie(value))
				: setHeader(name, value);

		const appendHeader = res.appendHeader?.bind(res);
		if (appendHeader) {
			res.appendHeader = (name, value) =>
				String(name).toLowerCase() === "set-cookie"
					? appendHeader(name, secureSetCookie(value) as string | string[])
					: appendHeader(name, value);
		}
	}

	if (!hasBody) {
		return handler(req, res);
	}

	let streamedBytes = 0;
	let limitTripped = false;
	const limiter = new Transform({
		transform(chunk, _encoding, callback) {
			const size = Buffer.isBuffer(chunk)
				? chunk.byteLength
				: Buffer.byteLength(chunk);
			streamedBytes += size;
			if (streamedBytes > MAX_AUTH_BODY_BYTES) {
				if (!limitTripped) {
					limitTripped = true;
					req.unpipe(limiter);
					req.pause();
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
	const onReqError = (err: Error) => {
		if (!limiter.destroyed) limiter.destroy(err);
	};
	const onReqAborted = () => {
		if (!limiter.destroyed) limiter.destroy();
	};
	req.once("error", onReqError);
	req.once("aborted", onReqAborted);
	req.pipe(limiter);

	const boundedReq = new Proxy(limiter as unknown as IncomingMessage, {
		get(target, prop) {
			if (prop in target) {
				const value = Reflect.get(target, prop);
				return typeof value === "function" ? value.bind(target) : value;
			}
			const value = Reflect.get(req, prop);
			return typeof value === "function" ? value.bind(req) : value;
		},
		set(target, prop, value) {
			if (prop in target) {
				return Reflect.set(target, prop, value);
			}
			return Reflect.set(req, prop, value);
		},
	});

	try {
		await handler(boundedReq, res);
	} catch (error) {
		if (!limitTripped) {
			throw error;
		}
	} finally {
		req.off("error", onReqError);
		req.off("aborted", onReqAborted);
		req.unpipe(limiter);
		if (!limiter.destroyed) limiter.destroy();
	}
}
