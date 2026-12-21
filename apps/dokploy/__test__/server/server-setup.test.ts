import { execFileSync, execSync } from "node:child_process";
import {
	chmodSync,
	existsSync,
	mkdirSync,
	mkdtempSync,
	rmSync,
	statSync,
	writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import {
	defaultCommand,
	reportDockerVersion,
	setupDirectories,
} from "@dokploy/server";
import { describe, expect, it, vi } from "vitest";

const resolveBin = (name: string) =>
	execSync(`command -v ${name}`, { encoding: "utf8" }).trim();

/**
 * Build a sandbox PATH so `command -v docker` only sees our fake docker
 * binary (or nothing), regardless of what the host has installed.
 */
const makeSandbox = (dockerShim?: string) => {
	const dir = mkdtempSync(path.join(tmpdir(), "dokploy-server-setup-"));
	for (const tool of ["awk", "tr"]) {
		const shim = path.join(dir, tool);
		writeFileSync(shim, `#!/bin/sh\nexec ${resolveBin(tool)} "$@"\n`);
		chmodSync(shim, 0o755);
	}
	if (dockerShim) {
		const shim = path.join(dir, "docker");
		writeFileSync(shim, dockerShim);
		chmodSync(shim, 0o755);
	}
	return dir;
};

const runReport = (sandboxPath: string) => {
	const script = [
		"DOCKER_VERSION=28.5.0",
		reportDockerVersion(),
		'echo "$DOCKER_VERSION_REPORT"',
	].join("\n");
	return execFileSync(resolveBin("bash"), ["-c", script], {
		encoding: "utf8",
		env: { ...process.env, PATH: sandboxPath },
	})
		.trim()
		.split("\n")
		.pop();
};

describe("reportDockerVersion", () => {
	it("reports the engine version when docker and its daemon are available", () => {
		const sandbox = makeSandbox(
			[
				"#!/bin/sh",
				'if [ "$1" = "--version" ]; then',
				'	echo "Docker version 25.0.0, build aaaaaaa"',
				"	exit 0",
				"fi",
				'if [ "$1" = "version" ]; then',
				'	echo "29.4.3"',
				"	exit 0",
				"fi",
				"exit 1",
			].join("\n"),
		);
		expect(runReport(sandbox)).toBe("29.4.3 (already installed)");
	});

	it("falls back to the client version when the daemon is unreachable", () => {
		const sandbox = makeSandbox(
			[
				"#!/bin/sh",
				'if [ "$1" = "--version" ]; then',
				'	echo "Docker version 29.4.3, build 055a478"',
				"	exit 0",
				"fi",
				'echo "Cannot connect to the Docker daemon" >&2',
				"exit 1",
			].join("\n"),
		);
		expect(runReport(sandbox)).toBe("29.4.3 (already installed)");
	});

	it("reports the pinned version to be installed when docker is missing", () => {
		expect(runReport(makeSandbox())).toBe("28.5.0 (will be installed)");
	});
});

describe("defaultCommand", () => {
	it.each([false, true])(
		"prints the detected Docker version in the setup banner (isBuildServer=%s)",
		(isBuildServer) => {
			const script = defaultCommand(isBuildServer);
			expect(script).toContain(reportDockerVersion());
			expect(script).toContain(
				'echo "| Docker            | $DOCKER_VERSION_REPORT"',
			);
			expect(script).not.toContain(
				'echo "| Docker            | $DOCKER_VERSION"',
			);
		},
	);

	it("migrates legacy /etc/dokploy/traefik before mkdir -p creates /etc/dokploy/haproxy and rewrites custom certificate paths", () => {
		const script = defaultCommand(false);
		const mvIdx = script.indexOf('mv "/etc/dokploy/traefik" "/etc/dokploy/haproxy"');
		const mkdirIdx = script.indexOf('mkdir -p "/etc/dokploy/haproxy"');
		expect(mvIdx).toBeGreaterThan(-1);
		expect(mkdirIdx).toBeGreaterThan(mvIdx);
		expect(script).toContain(
			"for cert_yml in /etc/dokploy/haproxy/dynamic/certificates/*/certificate.yml",
		);
	});
});

describe("setupDirectories legacy migration", () => {
	it("renames legacy .docker/traefik -> .docker/haproxy in-place preserving directory and config inodes", () => {
		const cwd = mkdtempSync(path.join(tmpdir(), "dokploy-migrate-"));
		const cwdSpy = vi.spyOn(process, "cwd").mockReturnValue(cwd);
		vi.stubEnv("NODE_ENV", "test");
		try {
			const legacyDir = path.join(cwd, ".docker", "traefik");
			const legacyDynamic = path.join(legacyDir, "dynamic");
			const legacyConfig = path.join(legacyDir, "traefik.yml");
			mkdirSync(legacyDynamic, { recursive: true });
			writeFileSync(
				legacyConfig,
				"providers:\n  file:\n    directory: /etc/dokploy/traefik/dynamic\n",
				"utf8",
			);
			writeFileSync(path.join(legacyDynamic, "app.yml"), "http: {}\n", "utf8");

			const origDynIno = statSync(legacyDynamic).ino;
			const origCfgIno = statSync(legacyConfig).ino;

			setupDirectories();

			const nextDir = path.join(cwd, ".docker", "haproxy");
			const nextDynamic = path.join(nextDir, "dynamic");
			const nextConfig = path.join(nextDir, "haproxy.yml");
			expect(existsSync(legacyDir)).toBe(false);
			expect(existsSync(nextConfig)).toBe(true);
			expect(existsSync(path.join(nextDynamic, "app.yml"))).toBe(true);
			expect(statSync(nextDynamic).ino).toBe(origDynIno);
			expect(statSync(nextConfig).ino).toBe(origCfgIno);
		} finally {
			cwdSpy.mockRestore();
			vi.unstubAllEnvs();
			rmSync(cwd, { recursive: true, force: true });
		}
	});
});
