import fs from "node:fs";
import fsp from "node:fs/promises";
import type { IncomingMessage, ServerResponse } from "node:http";
import path from "node:path";
import { pipeline } from "node:stream/promises";

const MIME_TYPES: Record<string, string> = {
	".html": "text/html; charset=utf-8",
	".js": "text/javascript; charset=utf-8",
	".mjs": "text/javascript; charset=utf-8",
	".css": "text/css; charset=utf-8",
	".json": "application/json; charset=utf-8",
	".svg": "image/svg+xml",
	".png": "image/png",
	".jpg": "image/jpeg",
	".jpeg": "image/jpeg",
	".gif": "image/gif",
	".webp": "image/webp",
	".avif": "image/avif",
	".ico": "image/x-icon",
	".txt": "text/plain; charset=utf-8",
	".woff": "font/woff",
	".woff2": "font/woff2",
	".ttf": "font/ttf",
	".map": "application/json; charset=utf-8",
	".wasm": "application/wasm",
	".webmanifest": "application/manifest+json",
};

interface BunFileLike {
	size: number;
	exists: () => Promise<boolean>;
	arrayBuffer: () => Promise<ArrayBuffer>;
}

const getBunFile = (): ((filePath: string) => BunFileLike) | undefined =>
	(
		globalThis as unknown as {
			Bun?: { file?: (filePath: string) => BunFileLike };
		}
	).Bun?.file;

export const createStaticHandler = (distDir: string) => {
	const resolvedDistDir = path.resolve(distDir);
	const distPrefix = resolvedDistDir.endsWith(path.sep)
		? resolvedDistDir
		: `${resolvedDistDir}${path.sep}`;
	const bunFile = getBunFile();

	return async (
		req: IncomingMessage,
		res: ServerResponse,
		url: URL,
	): Promise<boolean> => {
		if (req.method !== "GET" && req.method !== "HEAD") {
			return false;
		}

		let pathname: string;
		try {
			pathname = decodeURIComponent(url.pathname);
		} catch {
			res.writeHead(400).end();
			return true;
		}
		if (pathname === "/" || pathname.includes("\0")) {
			return false;
		}

		const filePath = path.resolve(resolvedDistDir, `.${pathname}`);
		if (!filePath.startsWith(distPrefix)) {
			res.writeHead(403).end();
			return true;
		}

		let fileSize: number;
		let bunHandle: BunFileLike | undefined;
		try {
			const stats = await fsp.stat(filePath);
			if (!stats.isFile()) {
				return false;
			}
			fileSize = stats.size;
			if (bunFile) {
				bunHandle = bunFile(filePath);
			}
		} catch {
			return false;
		}

		const cacheControl = pathname.startsWith("/assets/")
			? "public, max-age=31536000, immutable"
			: "public, max-age=0, must-revalidate";
		res.writeHead(200, {
			"content-type":
				MIME_TYPES[path.extname(filePath).toLowerCase()] ??
				"application/octet-stream",
			"content-length": String(fileSize),
			"cache-control": cacheControl,
		});

		if (req.method === "HEAD") {
			res.end();
			return true;
		}

		if (bunHandle && fileSize <= 8 * 1024 * 1024) {
			const bytes = new Uint8Array(await bunHandle.arrayBuffer());
			res.end(bytes);
			return true;
		}

		const readStream = fs.createReadStream(filePath);
		res.once("close", () => {
			if (!readStream.destroyed) readStream.destroy();
		});
		try {
			await pipeline(readStream, res);
		} catch {
			if (!res.destroyed) res.destroy();
		}
		return true;
	};
};
