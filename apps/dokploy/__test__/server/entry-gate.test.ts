import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import http from "node:http";
import type { AddressInfo } from "node:net";
import { tmpdir } from "node:os";
import path from "node:path";
import { Duplex } from "node:stream";
import { afterEach, describe, expect, it, vi } from "vitest";
import {
	createEntryGate,
	ENTRY_GATE_COOKIE_NAME,
	installEntryGateOnUpgrade,
	resolveEntryPath,
	validateEntryPath,
} from "../../server/entry-gate";

const tempDirs: string[] = [];

afterEach(() => {
	for (const d of tempDirs.splice(0)) {
		rmSync(d, { recursive: true, force: true });
	}
});

const request = (
	port: number,
	reqPath: string,
	options: {
		method?: string;
		headers?: Record<string, string>;
	} = {},
): Promise<{
	status: number;
	headers: http.IncomingHttpHeaders;
	body: string;
}> =>
	new Promise((resolve, reject) => {
		const req = http.request(
			{
				host: "127.0.0.1",
				port,
				path: reqPath,
				method: options.method ?? "GET",
				headers: options.headers,
			},
			(res) => {
				const chunks: Buffer[] = [];
				res.on("data", (c) => chunks.push(Buffer.from(c)));
				res.on("end", () => {
					resolve({
						status: res.statusCode ?? 0,
						headers: res.headers,
						body: Buffer.concat(chunks).toString("utf8"),
					});
				});
			},
		);
		req.on("error", reject);
		req.end();
	});

describe("Stealth Entry Path Gate", () => {
	it("validates single-segment safe paths and rejects reserved or weak ones", () => {
		expect(validateEntryPath("/hereisamagicstring/")).toBe(
			"hereisamagicstring",
		);
		expect(validateEntryPath("aB9._~-12345678")).toBe("aB9._~-12345678");

		for (const bad of [
			"",
			"short",
			"two/segments",
			"has space here",
			"dashboard",
			"register",
			"api",
			"../traversal",
		]) {
			expect(() => validateEntryPath(bad)).toThrow();
		}
	});

	it("resolves entry path from env or Docker secret file", () => {
		expect(resolveEntryPath({})).toBeNull();
		expect(resolveEntryPath({ DOKPLOY_ENTRY_PATH: "/secretPortal99/" })).toBe(
			"secretPortal99",
		);

		const dir = mkdtempSync(path.join(tmpdir(), "dokploy-gate-"));
		tempDirs.push(dir);
		const secretFile = path.join(dir, "entry-path");
		writeFileSync(secretFile, "fileSecretPath2026\n", "utf8");

		expect(resolveEntryPath({ DOKPLOY_ENTRY_PATH_FILE: secretFile })).toBe(
			"fileSecretPath2026",
		);
	});

	it("blocks all public routes with stealth 404 until magic path sets HttpOnly cookie", async () => {
		const gate = createEntryGate({
			entryPath: "hereisamagicstring",
			secret: "test-super-secret-key",
		});
		expect(gate.enabled).toBe(true);

		const server = http.createServer((req, res) => {
			const url = new URL(req.url ?? "/", "http://localhost");
			// Simulate external traffic unless x-sim-loopback header is explicitly set
			const simLoopback = req.headers["x-sim-loopback"] === "1";
			if (gate.handleRequest(req, res, url, simLoopback)) {
				return;
			}
			res.writeHead(200, { "content-type": "text/plain" });
			res.end(`OK:${url.pathname}`);
		});

		await new Promise<void>((resolve) =>
			server.listen(0, "127.0.0.1", resolve),
		);
		const { port } = server.address() as AddressInfo;

		try {
			// Unauthorized probes get stealth 404 (no Dokploy headers or redirects)
			for (const blockedPath of [
				"/",
				"/register",
				"/dashboard/home",
				"/assets/app.js",
				"/api/health",
				"/api/trpc/settings.isAdminPresent",
				"/api/auth/get-session",
				"/wrongmagicstring",
			]) {
				const res = await request(port, blockedPath);
				expect(res.status).toBe(404);
				expect(res.body).toBe("Not Found");
				expect(res.headers["set-cookie"]).toBeUndefined();
				expect(res.headers["x-frame-options"]).toBeUndefined();
			}

			// Loopback healthcheck passes
			const health = await request(port, "/api/trpc/settings.health", {
				headers: { "x-sim-loopback": "1" },
			});
			expect(health.status).toBe(200);

			// Webhook POSTs are blocked by default (zero Dokploy fingerprint)
			const webhookPostBlocked = await request(port, "/api/deploy/github", {
				method: "POST",
			});
			expect(webhookPostBlocked.status).toBe(404);
			const webhookGet = await request(port, "/api/deploy/github", {
				method: "GET",
			});
			expect(webhookGet.status).toBe(404);

			// Visiting magic path with POST is blocked
			const magicPost = await request(port, "/hereisamagicstring", {
				method: "POST",
			});
			expect(magicPost.status).toBe(404);

			// Visiting magic path over HTTP unlocks via HttpOnly session cookie + 302 to /
			const unlockHttp = await request(port, "/hereisamagicstring");
			expect(unlockHttp.status).toBe(302);
			expect(unlockHttp.headers.location).toBe("/");
			expect(unlockHttp.headers["referrer-policy"]).toBe("no-referrer");
			expect(unlockHttp.headers["cache-control"]).toContain("no-store");
			const rawCookie = unlockHttp.headers["set-cookie"]?.[0] ?? "";
			expect(rawCookie).toContain(`${ENTRY_GATE_COOKIE_NAME}=`);
			expect(rawCookie).toContain("HttpOnly");
			expect(rawCookie).toContain("SameSite=Lax");
			expect(rawCookie).not.toContain("Secure");

			// Visiting magic path over HTTPS adds Secure attribute
			const unlockHttps = await request(port, "/hereisamagicstring/", {
				headers: { "x-forwarded-proto": "https" },
			});
			expect(unlockHttps.status).toBe(302);
			expect(unlockHttps.headers["set-cookie"]?.[0]).toContain("; Secure");

			// With valid cookie, panel routes work normally
			const cookiePair = rawCookie.split(";")[0]!;
			const home = await request(port, "/", {
				headers: { cookie: cookiePair },
			});
			expect(home.status).toBe(200);
			expect(home.body).toBe("OK:/");

			const apiCall = await request(port, "/api/trpc/settings.isAdminPresent", {
				headers: { cookie: cookiePair },
			});
			expect(apiCall.status).toBe(200);

			// Tampered cookie is rejected with 404
			const tampered = await request(port, "/", {
				headers: { cookie: `${ENTRY_GATE_COOKIE_NAME}=forged-value` },
			});
			expect(tampered.status).toBe(404);
		} finally {
			await new Promise<void>((resolve) => server.close(() => resolve()));
		}
	});

	it("blocks unauthorized WebSocket upgrades before any WS listener fires", () => {
		const gate = createEntryGate({
			entryPath: "hereisamagicstring",
			secret: "test-super-secret-key",
		});
		const server = http.createServer();
		installEntryGateOnUpgrade(server, gate);

		const downstreamUpgrade = vi.fn();
		server.on("upgrade", downstreamUpgrade);

		const written: string[] = [];
		const fakeSocket = new Duplex({
			read() {},
			write(chunk, _enc, cb) {
				written.push(chunk.toString("utf8"));
				cb();
			},
		});

		server.emit(
			"upgrade",
			{ headers: {} } as http.IncomingMessage,
			fakeSocket,
			Buffer.alloc(0),
		);
		expect(downstreamUpgrade).not.toHaveBeenCalled();
		expect(written.join("")).toContain("HTTP/1.1 404 Not Found");
		expect(fakeSocket.writableEnded || fakeSocket.destroyed).toBe(true);

		// Calling installEntryGateOnUpgrade again must be idempotent (no double-wrap).
		installEntryGateOnUpgrade(server, gate);

		// Valid cookie (even alongside a decoy duplicate cookie) allows upgrade to reach downstream listener
		const validSocket = new Duplex({
			read() {},
			write(_c, _e, cb) {
				cb();
			},
		});
		server.emit(
			"upgrade",
			{
				headers: {
					cookie: `${ENTRY_GATE_COOKIE_NAME}=stale; ${ENTRY_GATE_COOKIE_NAME}=${gate.cookieValue}`,
				},
			} as http.IncomingMessage,
			validSocket,
			Buffer.alloc(0),
		);
		expect(downstreamUpgrade).toHaveBeenCalledTimes(1);
	});
});
