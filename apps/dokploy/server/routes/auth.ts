import type { IncomingMessage, ServerResponse } from "node:http";
import { auth } from "@dokploy/server/index";
import { toNodeHandler } from "better-auth/node";
import { isHttpsRequest, secureSetCookie } from "@/lib/secure-cookies";

const handler = toNodeHandler(auth.handler);

const isValidHostHeader = (rawHost: string | undefined): boolean => {
	if (rawHost === undefined) return true;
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

export default function authHandler(req: IncomingMessage, res: ServerResponse) {
	if (!isValidHostHeader(req.headers.host)) {
		res.writeHead(400, { "content-type": "text/plain" });
		res.end("Bad Request");
		return;
	}

	const https = isHttpsRequest(req.headers["x-forwarded-proto"]);
	if (req.headers["x-forwarded-proto"] !== undefined) {
		// Normalize comma-separated X-Forwarded-Proto (e.g. "https, http") so better-auth constructs valid URLs.
		req.headers["x-forwarded-proto"] = https ? "https" : "http";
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

	return handler(req, res);
}
