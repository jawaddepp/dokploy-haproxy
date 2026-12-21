import {
	existsSync,
	mkdtempSync,
	readFileSync,
	rmSync,
	writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { detectCDNProvider } from "@dokploy/server/services/cdn";
import {
	DEFAULT_HAPROXY_TUNING,
	haproxyTuningSchema,
	readGeneratedHaproxyConfig,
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
import * as processUtils from "@dokploy/server/utils/process/execAsync";
import { afterEach, describe, expect, it, vi } from "vitest";

const tempDirs: string[] = [];

vi.mock("@dokploy/server/constants", async (importOriginal) => {
	const actual =
		await importOriginal<typeof import("@dokploy/server/constants")>();
	return {
		...actual,
		paths: () => {
			let base = tempDirs[tempDirs.length - 1];
			if (!base) {
				base = mkdtempSync(path.join(tmpdir(), "dokploy-hp-test-"));
				tempDirs.push(base);
			}
			return {
				...actual.paths(),
				MAIN_TRAEFIK_PATH: base,
				DYNAMIC_TRAEFIK_PATH: path.join(base, "dynamic"),
			};
		},
	};
});

afterEach(() => {
	vi.restoreAllMocks();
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
			"maxconn 50000",
			"nbthread 4",
			"tune.bufsize banana",
			"http-reuse safe",
		]) {
			expect(() =>
				haproxyTuningSchema.parse({
					...DEFAULT_HAPROXY_TUNING,
					customGlobal: [badDirective],
				}),
			).toThrow();
		}
		for (const badDefaults of [
			"compression offload",
			"compression minsize-res 4294967296",
			"option httplog",
			"option forwardfor",
			"maxpipes 100",
			"tune.maxrewrite 4096",
		]) {
			expect(() =>
				haproxyTuningSchema.parse({
					...DEFAULT_HAPROXY_TUNING,
					customDefaults: [badDefaults],
				}),
			).toThrow();
		}
		expect(() =>
			haproxyTuningSchema.parse({
				...DEFAULT_HAPROXY_TUNING,
				timeoutTunnel: "25d",
			}),
		).toThrow();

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
			enableFloodProtection: false,
			maxServerConn: 0,
			connRatePerIP: 0,
			httpErrRatePerIP: 12,
			trustedProxies: ["192.0.2.1", "2001:db8::/32"],
			customGlobal: ["tune.quic.fe.tx.udp-gso off"],
			customDefaults: ["timeout queue 6s"],
			tlsMinVersion: "TLSv1.3",
			enableCompression: true,
			hstsMaxAge: 31536000,
		});
		expect(updated.maxconn).toBe(25000);

		const file = path.join(dir, "dynamic", "haproxy-tuning.yml");
		expect(existsSync(file)).toBe(true);
		expect(readFileSync(file, "utf8")).toContain("maxconn: 25000");

		const reloaded = await readHaproxyTuning();
		expect(reloaded).toEqual(updated);
		expect(reloaded.maxconn).toBe(25000);
		expect(reloaded.tlsMinVersion).toBe("TLSv1.3");
		expect(reloaded.enableCompression).toBe(true);
		expect(reloaded.hstsMaxAge).toBe(31536000);
	});
});

describe("edge traffic limits", () => {
	it("merges old files with native defaults and preserves individual opt-outs", () => {
		expect(haproxyTuningSchema.parse({ maxconn: 12345 })).toMatchObject({
			maxServerConn: 8192,
			enableFloodProtection: true,
			floodTableSize: 100_000,
			maxConnPerIP: 1024,
			connRatePerIP: 3000,
			httpReqRatePerIP: 20_000,
			httpErrRatePerIP: 2000,
			trustedProxies: [],
		});
		const overrides = {
			maxServerConn: 0,
			maxConnPerIP: 0,
			connRatePerIP: 0,
			httpReqRatePerIP: 0,
			httpErrRatePerIP: 0,
			trustedProxies: [
				"192.0.2.1",
				"2001:db8::1",
				"10.0.0.0/8",
				"2001:db8::/32",
			],
		};
		expect(haproxyTuningSchema.parse(overrides)).toMatchObject(overrides);
	});

	it("rejects invalid table sizes, ceilings, directives and address lists", () => {
		for (const invalid of [
			{ maxServerConn: -1 },
			{ floodTableSize: 1023 },
			{ floodTableSize: 1_000_001 },
			{ maxConnPerIP: 1_000_001 },
			{ connRatePerIP: 0.5 },
			{ httpReqRatePerIP: 10_000_001 },
			{ httpErrRatePerIP: -1 },
			{ enableFloodProtection: "false" },
			{ trustedProxies: Array(257).fill("192.0.2.1") },
			...[
				"test.local",
				"192.0.2.1/33",
				"2001:db8::/129",
				"fe80::1%eth0",
				"127.0.0.1\nbind :80",
			].map((peer) => ({ trustedProxies: [peer] })),
			...[
				"tune.stick-counters 1",
				"tune.quic.fe.tx.udp-gso 1",
				"tune.h2.fe.max-rst-at-once 0",
				"tune.quic.fe.sec.retry-threshold -1",
				"tune.quic.fe.max-idle-timeout invalid",
				"tune.quic.fe.max-idle-timeout 31d",
			].map((line) => ({ customGlobal: [line] })),
			{ customDefaults: ["tune.h2.fe.max-rst-at-once 8"] },
		]) {
			expect(
				haproxyTuningSchema.safeParse(invalid).success,
				JSON.stringify(invalid),
			).toBe(false);
		}
	});

	it("accepts H2 and QUIC tuning including saved legacy aliases", () => {
		const customGlobal = [
			"tune.h2.fe.max-rst-at-once 24",
			"tune.h2.fe.glitches-threshold 64",
			"tune.h2.be.glitches-threshold 64",
			"tune.h2.be.max-frames-at-once 128",
			"tune.quic.sec.stateless-reset-rate 100",
			"tune.h2.fe.max-frames-at-once 256",
			"tune.h2.fe.max-total-streams 100000",
			"tune.quic.fe.cc.max-frame-loss 12",
			"tune.quic.fe.max-idle-timeout 90s",
			"tune.quic.fe.sec.retry-threshold 200",
			"tune.quic.fe.sec.glitches-threshold 80",
			"tune.quic.fe.stream.max-concurrent 120",
			"tune.quic.fe.tx.udp-gso off",
			"tune.quic.frontend.max-idle-timeout 60s",
			"tune.quic.max-frame-loss 8",
			"tune.stick-counters 2",
		];
		expect(haproxyTuningSchema.parse({ customGlobal }).customGlobal).toEqual(
			customGlobal,
		);
	});

	it("does not replace an invalid policy with editable defaults or echo its content", async () => {
		const dir = mkdtempSync(path.join(tmpdir(), "dokploy-hp-test-"));
		tempDirs.push(dir);
		await writeHaproxyTuning(DEFAULT_HAPROXY_TUNING);
		const file = path.join(dir, "dynamic", "haproxy-tuning.yml");
		for (const raw of [
			"trustedProxies: [private.invalid]",
			"trustedProxies: [",
		]) {
			writeFileSync(file, raw);
			await expect(readHaproxyTuning()).rejects.toThrow(
				/^Invalid haproxy-tuning.yml\. Correct the file before editing it here\.$/,
			);
			expect(readFileSync(file, "utf8")).toBe(raw);
		}
	});

	it("preserves inherited traefik.yml haproxy policy via sparse overrides and accepts YAML null/legacy entries", async () => {
		const dir = mkdtempSync(path.join(tmpdir(), "dokploy-hp-test-"));
		tempDirs.push(dir);

		writeFileSync(
			path.join(dir, "traefik.yml"),
			[
				"haproxy:",
				"  maxconn: 1234",
				"  maxConnPerIP: 123",
				"  defaultBalance: static-rr",
				"  trustedProxies:",
				"    - 192.0.2.1",
			].join("\n"),
		);

		const effective = await readHaproxyTuning();
		expect(effective.maxconn).toBe(1234);
		expect(effective.maxConnPerIP).toBe(123);
		expect(effective.defaultBalance).toBe("static-rr");
		expect(effective.trustedProxies).toEqual(["192.0.2.1"]);

		// Toggling an unrelated field writes ONLY that override so traefik.yml policy is never masked.
		await writeHaproxyTuning({ ...effective, http3: false });
		const writtenRaw = readFileSync(
			path.join(dir, "dynamic", "haproxy-tuning.yml"),
			"utf8",
		);
		expect(writtenRaw).toContain("http3: false");
		expect(writtenRaw).not.toContain("trustedProxies");
		expect(writtenRaw).not.toContain("maxconn");
		expect(writtenRaw).not.toContain("maxConnPerIP");

		const reloaded = await readHaproxyTuning();
		expect(reloaded.http3).toBe(false);
		expect(reloaded.maxconn).toBe(1234);
		expect(reloaded.maxConnPerIP).toBe(123);
		expect(reloaded.trustedProxies).toEqual(["192.0.2.1"]);

		// Null keys, maxconn: 0, tab-indented comments, and legacy removed directives load cleanly.
		writeFileSync(
			path.join(dir, "dynamic", "haproxy-tuning.yml"),
			[
				"maxconn: 0",
				"trustedProxies:",
				"customGlobal:",
				'  - "\t# legacy note"',
				"  - tune.quic.frontend.conn-tx-buffers.limit 20",
				"  - tune.maxrewrite 4096",
			].join("\n"),
		);
		const compat = await readHaproxyTuning();
		expect(compat.maxconn).toBe(1234);
		expect(compat.trustedProxies).toEqual(["192.0.2.1"]);
		expect(compat.customGlobal).toEqual(["\t# legacy note", "tune.maxrewrite 4096"]);
	});

	it("redacts the exact path, cookie, header, health-check, and ACL sensitive values from generated configuration in the dashboard", async () => {
		const stdout = [
			"    acl __stealth_magic_path path -m str -- /testSecret123 /testSecret123/",
			"    acl __stealth_valid_cookie req.cook(__dokploy_gate) -m str -- localCookie123",
			'    http-request set-header Authorization "Bearer secretJwtToken"',
			'    http-request add-header X-Api-Key "addedSecretKey"',
			'    http-response set-header X-Api-Key "superSecretApiKey"',
			'    http-check send meth GET uri /health ver HTTP/1.1 hdr Host api.local hdr Authorization "Bearer hcSecret" hdr X-Probe ok',
			'    acl m_0_0 req.hdr(X-Api-Key) -m str -- "aclSecretVal"',
			"    http-request set-header X-Forwarded-Proto https",
			"    http-request silent-drop unless __stealth_valid_cookie",
		].join("\n");
		vi.spyOn(processUtils, "execAsync").mockResolvedValueOnce({
			stdout,
			stderr: "",
		});
		const redacted = await readGeneratedHaproxyConfig();
		expect(redacted).toContain("silent-drop unless __stealth_valid_cookie");
		expect(redacted).toContain("http-request set-header X-Forwarded-Proto https");
		expect(redacted).toContain("hdr X-Probe ok");
		expect(redacted?.match(/\[REDACTED\]/g)).toHaveLength(7);
		expect(redacted).not.toMatch(
			/testSecret123|localCookie123|secretJwtToken|addedSecretKey|superSecretApiKey|hcSecret|aclSecretVal/,
		);
	});

	it("ignores Object.prototype keys and invalid static traefik.yml tuning keys without blocking writes, refuses overwriting malformed haproxy-tuning.yml, and returns effective merged config", async () => {
		const dir = mkdtempSync(path.join(tmpdir(), "dokploy-hp-test-"));
		tempDirs.push(dir);

		writeFileSync(
			path.join(dir, "traefik.yml"),
			[
				"haproxy:",
				"  toString: evil",
				"  constructor: evil",
				"  maxconn: 5555",
				"  tlsMinVersion: TLSv1.0",
				"  customGlobal:",
				"    - tune.maxrewrite 4096",
			].join("\n"),
		);

		const read = await readHaproxyTuning();
		expect(read.maxconn).toBe(5555);
		expect(read.tlsMinVersion).toBe("TLSv1.2");
		expect(read.customGlobal).toEqual(["tune.maxrewrite 4096"]);

		// Omitting customGlobal when writing must still return the effective inherited customGlobal.
		const saved = await writeHaproxyTuning({
			...DEFAULT_HAPROXY_TUNING,
			maxconn: 5555,
			http3: false,
		});
		expect(saved.http3).toBe(false);
		expect(saved.customGlobal).toEqual(["tune.maxrewrite 4096"]);

		// Malformed haproxy-tuning.yml MUST fail writes instead of silently overwriting all keys.
		const tuningFile = path.join(dir, "dynamic", "haproxy-tuning.yml");
		writeFileSync(tuningFile, "trustedProxies: [");
		await expect(writeHaproxyTuning(DEFAULT_HAPROXY_TUNING)).rejects.toThrow(
			/^Invalid haproxy-tuning.yml\. Correct the file before editing it here\.$/,
		);
		expect(readFileSync(tuningFile, "utf8")).toBe("trustedProxies: [");
	});

	it("propagates remote cat exit status via exec cat, uses LC_ALL=C for permission checks, and verifies remote writes via base64 + byte length", async () => {
		const spy = vi
			.spyOn(processUtils, "execAsyncRemote")
			.mockResolvedValue({ stdout: "maxconn: 9000\n", stderr: "" });
		const cfg = await readHaproxyTuning("srv-remote-1");
		expect(cfg.maxconn).toBe(9000);
		const readCommands = spy.mock.calls.map((c) => c[1]);
		expect(readCommands.some((cmd) => cmd.includes("then exec cat "))).toBe(
			true,
		);
		expect(readCommands.some((cmd) => cmd.includes("LC_ALL=C ls -ld"))).toBe(
			true,
		);

		spy.mockClear();
		spy.mockResolvedValue({ stdout: "", stderr: "" });
		await writeHaproxyTuning(
			{ ...DEFAULT_HAPROXY_TUNING, maxconn: 15000 },
			"srv-remote-1",
		);
		const writeCommands = spy.mock.calls.map((c) => c[1]);
		expect(
			writeCommands.some(
				(cmd) => cmd.includes("base64 -d") && cmd.includes("wc -c"),
			),
		).toBe(true);
	});

	it("persists Cloudflare Mode & Origin Lock flags cleanly and detects Cloudflare IPv4 & IPv6 addresses", async () => {
		const dir = mkdtempSync(path.join(tmpdir(), "dokploy-hp-test-"));
		tempDirs.push(dir);

		const saved = await writeHaproxyTuning({
			...DEFAULT_HAPROXY_TUNING,
			cloudflareMode: true,
			cloudflareOriginLock: true,
			timeoutClient: "100s",
			timeoutServer: "100s",
			timeoutHttpKeepAlive: "65s",
		});
		expect(saved.cloudflareMode).toBe(true);
		expect(saved.cloudflareOriginLock).toBe(true);
		const reloaded = await readHaproxyTuning();
		expect(reloaded.cloudflareMode).toBe(true);
		expect(reloaded.cloudflareOriginLock).toBe(true);
		expect(reloaded.timeoutHttpKeepAlive).toBe("65s");

		expect(detectCDNProvider("104.21.45.12")?.name).toBe("cloudflare");
		expect(detectCDNProvider("172.67.180.55")?.name).toBe("cloudflare");
		expect(detectCDNProvider("2606:4700:3031::6815:2d0c")?.name).toBe(
			"cloudflare",
		);
		expect(detectCDNProvider("2a06:98c1:3120::1")?.name).toBe("cloudflare");
		expect(detectCDNProvider("187.126.31.113")).toBeNull();
		expect(detectCDNProvider("2001:db8::1")).toBeNull();
	});
});
