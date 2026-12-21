import type { IncomingMessage, ServerResponse } from "node:http";
import { Readable } from "node:stream";

interface FetchHandler {
	fetch: (request: Request) => Response | Promise<Response>;
}

const resolveSafeAuthority = (rawHost: string | undefined): string | null => {
	if (rawHost === undefined) return "localhost";
	const trimmed = rawHost.trim();
	if (!trimmed) return null;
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
			if (key === "set-cookie") return;
			outHeaders[key] = value;
		});
		const setCookies = response.headers.getSetCookie();
		if (setCookies.length > 0) {
			outHeaders["set-cookie"] = setCookies;
		}

		res.writeHead(response.status, outHeaders);
		if (response.body) {
			const stream = Readable.fromWeb(response.body as never);
			res.once("close", () => {
				if (!stream.destroyed) stream.destroy();
			});
			stream.on("error", () => {
				if (!res.destroyed) res.destroy();
			});
			stream.pipe(res);
		} else {
			res.end();
		}
	};
};
