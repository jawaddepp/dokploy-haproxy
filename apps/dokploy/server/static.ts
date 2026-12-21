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
	const realDistDirPromise = fsp
		.realpath(resolvedDistDir)
		.catch(() => resolvedDistDir);
	const isProd = process.env.NODE_ENV === "production";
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

		const realDistDir = await realDistDirPromise;
		const realDistPrefix = realDistDir.endsWith(path.sep)
			? realDistDir
			: `${realDistDir}${path.sep}`;

		let realFilePath: string;
		let stats: fs.Stats;
		try {
			realFilePath = await fsp.realpath(filePath);
			if (!realFilePath.startsWith(realDistPrefix)) {
				res.writeHead(403).end();
				return true;
			}
			stats = await fsp.stat(realFilePath);
			if (!stats.isFile()) {
				return false;
			}
		} catch {
			return false;
		}

		const ext = path.extname(realFilePath).toLowerCase();
		if (isProd && ext === ".map") {
			return false;
		}

		const relPath = realFilePath.slice(realDistPrefix.length);
		const isAsset =
			relPath.startsWith(`assets${path.sep}`) || relPath.startsWith("assets/");
		const cacheControl = isAsset
			? "public, max-age=31536000, immutable"
			: "public, max-age=0, must-revalidate";
		const contentType = MIME_TYPES[ext] ?? "application/octet-stream";

		if (req.method === "HEAD") {
			res.writeHead(200, {
				"content-type": contentType,
				"content-length": String(stats.size),
				"cache-control": cacheControl,
			});
			res.end();
			return true;
		}

		// Read small static assets completely BEFORE writing headers so content-length always matches exact bytes.
		if (stats.size <= 256 * 1024) {
			let bytes: Uint8Array;
			try {
				bytes = bunFile
					? new Uint8Array(await bunFile(realFilePath).arrayBuffer())
					: await fsp.readFile(realFilePath);
			} catch {
				return false;
			}
			res.writeHead(200, {
				"content-type": contentType,
				"content-length": String(bytes.byteLength),
				"cache-control": cacheControl,
			});
			res.end(bytes);
			return true;
		}

		let fileHandle: fsp.FileHandle;
		let fdStats: fs.Stats;
		let readStream: fs.ReadStream;
		try {
			fileHandle = await fsp.open(realFilePath, "r");
		} catch {
			return false;
		}
		try {
			fdStats = await fileHandle.stat();
			if (!fdStats.isFile()) {
				await fileHandle.close();
				return false;
			}
			// Always use fileHandle.createReadStream so the FileHandle lifecycle stays owned
			// and Bun's GC finalizer never double-closes a reassigned FD.
			readStream = fileHandle.createReadStream({ autoClose: true });
		} catch {
			await fileHandle.close().catch(() => {});
			return false;
		}

		res.writeHead(200, {
			"content-type": contentType,
			"content-length": String(fdStats.size),
			"cache-control": cacheControl,
		});

		const onClose = () => {
			if (!readStream.destroyed) readStream.destroy();
		};
		res.once("close", onClose);
		try {
			await pipeline(readStream, res);
		} catch {
			if (!res.destroyed) res.destroy();
		} finally {
			res.off("close", onClose);
		}
		return true;
	};
};
