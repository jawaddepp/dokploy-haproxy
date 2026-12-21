import type { IncomingMessage, ServerResponse } from "node:http";
import {
	emitAuditEvent,
	OPENAPI_MAX_JSON_BODY_SIZE,
	OPENAPI_MAX_UPLOAD_SIZE,
	requestAuditFields,
	validateRequest,
} from "@dokploy/server";
import { createOpenApiNodeHttpHandler } from "@dokploy/trpc-openapi";
import { appRouter } from "@/server/api/root";
import { createTRPCContext } from "@/server/api/trpc";
import { sendJson } from "../http";

const openApiHandler = createOpenApiNodeHttpHandler({
	router: appRouter,
	createContext: (opts) => createTRPCContext(opts as never),
	maxBodySize: OPENAPI_MAX_JSON_BODY_SIZE,
	onError:
		process.env.NODE_ENV === "development"
			? ({ path, error }) => {
					console.error(
						`❌ OpenAPI failed on ${path ?? "<no-path>"}: ${error.message}`,
					);
				}
			: undefined,
});

// Rejected here, these requests never reach the tRPC audit middleware.
const auditRejected = (
	req: IncomingMessage,
	status: number,
	canonicalPath: string,
	actor?: Awaited<ReturnType<typeof validateRequest>>,
) =>
	emitAuditEvent({
		source: "http",
		path: canonicalPath,
		type: req.method,
		ok: false,
		errorCode: String(status),
		...requestAuditFields(req, actor?.session, actor?.user),
		...(!actor?.session && req.headers["x-api-key"]
			? { authMethod: "apiKey" as const }
			: {}),
	});

const parseStrictContentLength = (
	raw: string | string[] | undefined,
): number | null => {
	const value = (Array.isArray(raw) ? raw[0] : raw)?.trim();
	if (!value || !/^\d+$/.test(value)) return null;
	const parsed = Number.parseInt(value, 10);
	return Number.isSafeInteger(parsed) && parsed >= 0 ? parsed : null;
};

export default async function handler(
	req: IncomingMessage,
	res: ServerResponse,
	procedurePath: string,
) {
	const encodedProcedurePath = procedurePath
		.split("/")
		.filter(Boolean)
		.map(encodeURIComponent)
		.join("/");
	const canonicalPath = `/api/${encodedProcedurePath}`;
	const result = await validateRequest(req);

	if ("rateLimited" in result && result.rateLimited) {
		const { retryAfterSeconds } = result.rateLimited;
		if (retryAfterSeconds) {
			res.setHeader("Retry-After", retryAfterSeconds);
		}
		auditRejected(req, 429, canonicalPath);
		sendJson(res, 429, { message: "Rate limit exceeded" });
		return;
	}

	const { session, user } = result;

	if (!user || !session) {
		// Only rejected credentials; anonymous scans would flood the stream.
		if (req.headers["x-api-key"] || req.headers.cookie) {
			auditRejected(req, 401, canonicalPath);
		}
		sendJson(res, 401, { message: "Unauthorized" });
		return;
	}

	// getMultipartBody doesn't accept maxBodySize, so we enforce both header and streaming byte caps here.
	const contentLength = parseStrictContentLength(req.headers["content-length"]);
	const isMultipart = (req.headers["content-type"] ?? "")
		.trimStart()
		.toLowerCase()
		.startsWith("multipart/form-data");

	if (isMultipart && contentLength === null) {
		auditRejected(req, 411, canonicalPath, result);
		sendJson(res, 411, { message: "Content-Length required" });
		return;
	}

	const limit = isMultipart
		? OPENAPI_MAX_UPLOAD_SIZE
		: OPENAPI_MAX_JSON_BODY_SIZE;

	if (contentLength !== null && contentLength > limit) {
		auditRejected(req, 413, canonicalPath, result);
		sendJson(res, 413, { message: "Payload too large" });
		return;
	}

	let streamedBytes = 0;
	let limitTripped = false;
	const onData = (chunk: Buffer | string) => {
		streamedBytes += Buffer.isBuffer(chunk)
			? chunk.byteLength
			: Buffer.byteLength(chunk);
		if (streamedBytes > limit && !limitTripped) {
			limitTripped = true;
			req.off("data", onData);
			auditRejected(req, 413, canonicalPath, result);
			if (!res.headersSent) {
				res.setHeader("Connection", "close");
				sendJson(res, 413, { message: "Payload too large" });
			}
			const timer = setTimeout(() => {
				if (!req.destroyed) req.destroy();
			}, 100);
			timer.unref?.();
		}
	};
	if (isMultipart) {
		req.on("data", onData);
	}

	const { search } = new URL(req.url ?? "/", "http://localhost");
	// The OpenAPI router matches procedures on paths relative to /api.
	req.url = `/${encodedProcedurePath}${search}`;
	try {
		await openApiHandler(req, res);
	} finally {
		if (isMultipart) {
			req.off("data", onData);
		}
	}
}
