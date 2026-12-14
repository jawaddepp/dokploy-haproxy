import { existsSync, mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import {
	DEFAULT_HAPROXY_TUNING,
	haproxyTuningSchema,
	readHaproxyTuning,
	writeHaproxyTuning,
} from "@dokploy/server/services/haproxy";
import { stripTraefikLabels } from "@dokploy/server/services/permission";
import {
	getProxyImageName,
	getProxyRecommendedVersion,
	HAPROXY_CONTAINER_NAME,
	HAPROXY_IMAGE,
	HAPROXY_VERSION,
	PROXY_CONTAINER_NAME,
	PROXY_ENGINE,
} from "@dokploy/server/setup/proxy-config";
import { afterEach, describe, expect, it, vi } from "vitest";

const tempDirs: string[] = [];

vi.mock("@dokploy/server/constants", async (importOriginal) => {
	const actual =
		await importOriginal<typeof import("@dokploy/server/constants")>();
	return {
		...actual,
		paths: () => {
			const base =
				tempDirs[tempDirs.length - 1] ??
				mkdtempSync(path.join(tmpdir(), "dokploy-hp-test-"));
			return {
				...actual.paths(),
				MAIN_TRAEFIK_PATH: base,
				DYNAMIC_TRAEFIK_PATH: path.join(base, "dynamic"),
			};
		},
	};
});

afterEach(() => {
	for (const d of tempDirs.splice(0)) {
		rmSync(d, { recursive: true, force: true });
	}
});

describe("HAProxy proxy-config defaults", () => {
	it("defaults to HAProxy engine with dokploy-haproxy container and image", () => {
		expect(PROXY_ENGINE).toBe("haproxy");
		expect(PROXY_CONTAINER_NAME).toBe(HAPROXY_CONTAINER_NAME);
		expect(getProxyImageName()).toBe(`${HAPROXY_IMAGE}:${HAPROXY_VERSION}`);
		expect(getProxyRecommendedVersion()).toBe(HAPROXY_VERSION);
	});
});

describe("haproxyTuningSchema & persistence", () => {
	it("validates safe tuning defaults and rejects invalid values", () => {
		expect(DEFAULT_HAPROXY_TUNING.maxconn).toBe(20000);
		expect(DEFAULT_HAPROXY_TUNING.http3).toBe(true);
		expect(DEFAULT_HAPROXY_TUNING.enableCompression).toBe(true);
		expect(DEFAULT_HAPROXY_TUNING.enableSecurityHeaders).toBe(true);
		expect(DEFAULT_HAPROXY_TUNING.tlsMinVersion).toBe("TLSv1.2");

		expect(() =>
			haproxyTuningSchema.parse({ ...DEFAULT_HAPROXY_TUNING, maxconn: 10 }),
		).toThrow();
		expect(() =>
			haproxyTuningSchema.parse({
				...DEFAULT_HAPROXY_TUNING,
				timeoutConnect: "5s; rm -rf /",
			}),
		).toThrow();
		expect(() =>
			haproxyTuningSchema.parse({
				...DEFAULT_HAPROXY_TUNING,
				tlsMinVersion: "TLSv1.0",
			}),
		).toThrow();
		for (const badDirective of [
			"lua-load /tmp/evil.lua",
			"frontend evil",
			"user root",
			"stats   socket /tmp/x.sock",
			"option   external-check",
			"tune.bufsize 16384\nfrontend evil",
			"server evil 1.2.3.4:80",
			"bind *:9999",
			"http-request deny",
			"tune.lua.maxmem 100",
			'maxconn "${SECRET}"',
			"maxconn %[env(SECRET)]",
		]) {
			expect(() =>
				haproxyTuningSchema.parse({
					...DEFAULT_HAPROXY_TUNING,
					customGlobal: [badDirective],
				}),
			).toThrow();
		}

		// Safe allowlisted tuning directives succeed
		expect(() =>
			haproxyTuningSchema.parse({
				...DEFAULT_HAPROXY_TUNING,
				customGlobal: ["tune.maxrewrite 4096"],
				customDefaults: ["http-reuse aggressive", "option prefer-last-server"],
			}),
		).not.toThrow();

		// RBAC label stripping covers both traefik.* and haproxy.*
		expect(
			stripTraefikLabels({
				"traefik.enable": "true",
				"haproxy.enable": "true",
				"haproxy.network": "dokploy-network",
				"app.version": "1.0.0",
			}),
		).toEqual({ "app.version": "1.0.0" });
	});

	it("writes and reads haproxy-tuning.yml atomically", async () => {
		const dir = mkdtempSync(path.join(tmpdir(), "dokploy-hp-test-"));
		tempDirs.push(dir);

		const initial = await readHaproxyTuning();
		expect(initial).toEqual(DEFAULT_HAPROXY_TUNING);

		const updated = await writeHaproxyTuning({
			...DEFAULT_HAPROXY_TUNING,
			maxconn: 25000,
			tlsMinVersion: "TLSv1.3",
			enableCompression: true,
			hstsMaxAge: 31536000,
		});
		expect(updated.maxconn).toBe(25000);

		const file = path.join(dir, "dynamic", "haproxy-tuning.yml");
		expect(existsSync(file)).toBe(true);
		expect(readFileSync(file, "utf8")).toContain("maxconn: 25000");

		const reloaded = await readHaproxyTuning();
		expect(reloaded.maxconn).toBe(25000);
		expect(reloaded.tlsMinVersion).toBe("TLSv1.3");
		expect(reloaded.enableCompression).toBe(true);
		expect(reloaded.hstsMaxAge).toBe(31536000);
	});
});
