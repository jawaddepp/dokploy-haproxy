import type { IncomingMessage, ServerResponse } from "node:http";

export const sendJson = (
	res: ServerResponse,
	status: number,
	body: unknown,
) => {
	res.writeHead(status, { "content-type": "application/json; charset=utf-8" });
	res.end(JSON.stringify(body));
};

export const sendText = (res: ServerResponse, status: number, body: string) => {
	res.statusCode = status;
	res.end(body);
};

export const redirect = (
	res: ServerResponse,
	status: number,
	location: string,
) => {
	res.writeHead(status, { location });
	res.end();
};

export const getSearchParams = (req: IncomingMessage) =>
	new URL(req.url ?? "/", "http://localhost").searchParams;

// A repeated parameter counts as invalid, like an array in Next's req.query.
export const getQueryParam = (req: IncomingMessage, name: string) => {
	const values = getSearchParams(req).getAll(name);
	return values.length === 1 ? values[0] : undefined;
};

export const getCookie = (req: IncomingMessage, name: string) => {
	for (const part of (req.headers.cookie ?? "").split(";")) {
		const index = part.indexOf("=");
		if (index === -1 || part.slice(0, index).trim() !== name) continue;
		const value = part.slice(index + 1).trim();
		try {
			return decodeURIComponent(value);
		} catch {
			return value;
		}
	}
	return undefined;
};

/** Reads and parses a JSON or urlencoded body, answering 413 and returning null when it exceeds `sizeLimit`. */
export const readBody = async (
	req: IncomingMessage,
	res: ServerResponse,
	sizeLimit: number,
): Promise<{ body: any } | null> => {
	if (req.method === "GET" || req.method === "HEAD") return { body: undefined };
	const rejectTooLarge = () => {
		if (!res.headersSent) {
			res.writeHead(413, {
				"content-type": "text/plain",
				connection: "close",
			});
		}
		if (!res.writableEnded) {
			res.once("finish", () => {
				if (!req.destroyed) req.destroy();
			});
			res.end("Body exceeded size limit");
			const timer = setTimeout(() => {
				if (!req.destroyed) req.destroy();
			}, 100);
			timer.unref?.();
		} else if (!req.destroyed) {
			req.destroy();
		}
	};
	const rawContentLength = req.headers["content-length"];
	if (typeof rawContentLength === "string" && /^\d+$/.test(rawContentLength.trim())) {
		const declared = Number.parseInt(rawContentLength.trim(), 10);
		if (Number.isFinite(declared) && declared > sizeLimit) {
			rejectTooLarge();
			return null;
		}
	}
	const bodyBuf = await new Promise<Buffer | null>((resolve) => {
		const chunks: Buffer[] = [];
		let size = 0;
		let settled = false;
		const cleanup = () => {
			req.off("data", onData);
			req.off("end", onEnd);
			req.off("error", onError);
			req.off("aborted", onAborted);
		};
		const finish = (result: Buffer | null) => {
			if (settled) return;
			settled = true;
			cleanup();
			resolve(result);
		};
		const onData = (chunk: Buffer | string) => {
			const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
			size += buf.length;
			if (size > sizeLimit) {
				req.pause();
				rejectTooLarge();
				finish(null);
				return;
			}
			chunks.push(buf);
		};
		const onEnd = () => finish(Buffer.concat(chunks, size));
		const onError = () => finish(null);
		const onAborted = () => finish(null);
		req.on("data", onData);
		req.once("end", onEnd);
		req.once("error", onError);
		req.once("aborted", onAborted);
	});
	if (bodyBuf === null) return null;
	if (bodyBuf.length === 0) return { body: undefined };
	const text = bodyBuf.toString("utf8");
	const contentType = req.headers["content-type"] ?? "";
	if (contentType.includes("application/json")) {
		try {
			return { body: JSON.parse(text) };
		} catch {
			return { body: text };
		}
	}
	if (contentType.includes("application/x-www-form-urlencoded")) {
		return { body: Object.fromEntries(new URLSearchParams(text)) };
	}
	return { body: text };
};
