import fsp from "node:fs/promises";
import path from "node:path";
import { quote } from "shell-quote";
import { parse, stringify } from "yaml";
import { z } from "zod";
import { paths } from "../constants";
import {
	HAPROXY_CONTAINER_NAME,
	LEGACY_TRAEFIK_CONTAINER_NAME,
	PROXY_CONTAINER_NAME,
} from "../setup/proxy-config";
import { execAsync, execAsyncRemote } from "../utils/process/execAsync";
import { haproxyLimitsSchema } from "../utils/traefik/haproxy-limits";

const DURATION_REGEX = /^[0-9]+(us|ms|s|m|h|d)?$/;
// HAProxy custom durations default to milliseconds and fit a signed 32-bit timer.
const milliseconds: Record<string, number> = {
	us: 0.001,
	ms: 1,
	s: 1000,
	m: 60_000,
	h: 3_600_000,
	d: 86_400_000,
};
const validCustomTimer = (value: string) => {
	const match = DURATION_REGEX.exec(value);
	if (!match) return false;
	const factor = milliseconds[match[1] ?? "ms"] ?? 1;
	return Number.parseInt(value, 10) * factor <= 2_147_483_647;
};
const POSITIVE_INT_REGEX = /^[0-9]+$/;
const SAFE_ARG_REGEX = /^[A-Za-z0-9._:/+-]+$/;
const FORBIDDEN_CHAR_REGEX = /["'\\$%;`{}]/;

const ALLOWED_NUMERIC_DIRECTIVES = new Set([
	"maxconn",
	"nbthread",
	"maxcompcpuusage",
	"maxcomprate",
	"maxpipes",
	"retries",
	"spread-checks",
	"ulimit-n",
]);

const ALLOWED_HTTP_REUSE_MODES = new Set([
	"never",
	"safe",
	"aggressive",
	"always",
]);

const ALLOWED_RETRY_ON_TOKENS = new Set([
	"none",
	"conn-failure",
	"empty-response",
	"junk-response",
	"response-timeout",
	"0rtt-rejected",
	"all-retryable-errors",
	"401",
	"403",
	"404",
	"408",
	"425",
	"429",
	"500",
	"501",
	"502",
	"503",
	"504",
]);

const ALLOWED_BALANCE_MODES = new Set([
	"roundrobin",
	"leastconn",
	"source",
	"uri",
	"first",
	"random",
	"static-rr",
]);

const ALLOWED_TIMEOUT_SUBTYPES = new Set([
	"connect",
	"client",
	"server",
	"tunnel",
	"http-request",
	"http-keep-alive",
	"queue",
	"check",
	"client-fin",
	"server-fin",
	"tarpit",
]);

const ALLOWED_OPTION_SUBTYPES = new Set([
	"httplog",
	"tcplog",
	"dontlognull",
	"dontlog-normal",
	"forwardfor",
	"http-keep-alive",
	"http-server-close",
	"httpclose",
	"redispatch",
	"abortonclose",
	"splice-auto",
	"splice-request",
	"splice-response",
	"tcp-smart-accept",
	"tcp-smart-connect",
	"tcpka",
	"clitcpka",
	"srvtcpka",
	"contstats",
	"log-health-checks",
	"prefer-last-server",
	"allbackups",
	"http-buffer-request",
	"socket-stats",
]);

const POSITIVE_TUNE_DIRECTIVES = new Set([
	"tune.h2.fe.glitches-threshold",
	"tune.h2.be.glitches-threshold",
	"tune.h2.fe.max-rst-at-once",
	"tune.h2.fe.max-frames-at-once",
	"tune.h2.be.max-frames-at-once",
	"tune.h2.fe.max-total-streams",
	"tune.quic.fe.cc.max-frame-loss",
	"tune.quic.fe.stream.max-concurrent",
	"tune.quic.fe.sec.glitches-threshold",
	"tune.quic.fe.sec.retry-threshold",
	"tune.quic.sec.stateless-reset-rate",
	"tune.quic.max-frame-loss",
]);

const ALLOWED_TUNE_DIRECTIVES = new Set([
	"tune.bufsize",
	"tune.maxrewrite",
	"tune.maxaccept",
	"tune.maxpollevents",
	"tune.idletimer",
	"tune.rcvbuf.client",
	"tune.rcvbuf.server",
	"tune.sndbuf.client",
	"tune.sndbuf.server",
	"tune.pipesize",
	"tune.http.maxhdr",
	"tune.http.cookielen",
	"tune.http.logurilen",
	"tune.h2.initial-window-size",
	"tune.h2.fe.initial-window-size",
	"tune.h2.be.initial-window-size",
	"tune.h2.max-concurrent-streams",
	"tune.h2.fe.max-concurrent-streams",
	"tune.h2.be.max-concurrent-streams",
	"tune.h2.header-table-size",
	"tune.ssl.cachesize",
	"tune.ssl.lifetime",
	"tune.ssl.maxrecord",
	"tune.ssl.default-dh-param",
	"tune.comp.maxlevel",
	"tune.listener.default-shards",
	"tune.listener.multi-queue",
	"tune.memory.hot-size",
	"tune.vars.global-max-size",
	"tune.vars.proc-max-size",
	"tune.vars.reqres-max-size",
	"tune.vars.sess-max-size",
	"tune.vars.txn-max-size",
]);

export const isSafeHaproxyCustomDirective = (line: string): boolean => {
	for (let i = 0; i < line.length; i++) {
		const code = line.charCodeAt(i);
		if (code < 0x20 || code === 0x7f) {
			return false;
		}
	}
	const trimmed = line.trim();
	if (!trimmed || trimmed.startsWith("#")) {
		return true;
	}
	if (FORBIDDEN_CHAR_REGEX.test(trimmed)) {
		return false;
	}
	const parts = trimmed.split(/\s+/);
	if (parts.length === 0 || !parts.every((p) => SAFE_ARG_REGEX.test(p))) {
		return false;
	}
	const first = (parts[0] ?? "").toLowerCase();
	if (ALLOWED_NUMERIC_DIRECTIVES.has(first)) {
		return parts.length === 2 && POSITIVE_INT_REGEX.test(parts[1] ?? "");
	}
	if (POSITIVE_TUNE_DIRECTIVES.has(first) || first === "tune.stick-counters") {
		const value = Number(parts[1]);
		return (
			parts.length === 2 &&
			POSITIVE_INT_REGEX.test(parts[1] ?? "") &&
			(first === "tune.stick-counters"
				? value >= 2 && value <= 100
				: value > 0 && value <= 2_147_483_647)
		);
	}
	if (first === "tune.quic.fe.tx.udp-gso") {
		return parts.length === 2 && (parts[1] === "on" || parts[1] === "off");
	}
	if (
		first === "hard-stop-after" ||
		first === "tune.quic.fe.max-idle-timeout" ||
		first === "tune.quic.frontend.max-idle-timeout"
	) {
		return parts.length === 2 && validCustomTimer(parts[1] ?? "");
	}
	if (first === "http-reuse") {
		return (
			parts.length === 2 &&
			ALLOWED_HTTP_REUSE_MODES.has((parts[1] ?? "").toLowerCase())
		);
	}
	if (first === "retry-on") {
		return (
			parts.length >= 2 &&
			parts
				.slice(1)
				.every((tok) => ALLOWED_RETRY_ON_TOKENS.has(tok.toLowerCase()))
		);
	}
	if (first === "balance") {
		return (
			parts.length === 2 &&
			ALLOWED_BALANCE_MODES.has((parts[1] ?? "").toLowerCase())
		);
	}
	if (first === "timeout") {
		return (
			parts.length === 3 &&
			ALLOWED_TIMEOUT_SUBTYPES.has((parts[1] ?? "").toLowerCase()) &&
			validCustomTimer(parts[2] ?? "")
		);
	}
	if (first === "option") {
		return (
			parts.length === 2 &&
			ALLOWED_OPTION_SUBTYPES.has((parts[1] ?? "").toLowerCase())
		);
	}
	if (first === "no") {
		return (
			parts.length === 3 &&
			(parts[1] ?? "").toLowerCase() === "option" &&
			ALLOWED_OPTION_SUBTYPES.has((parts[2] ?? "").toLowerCase())
		);
	}
	if (first === "compression") {
		const sub = (parts[1] ?? "").toLowerCase();
		if (sub === "offload") return parts.length === 2;
		if (sub === "algo")
			return parts.length === 3 && (parts[2] ?? "").toLowerCase() === "gzip";
		if (sub === "minsize-res")
			return parts.length === 3 && POSITIVE_INT_REGEX.test(parts[2] ?? "");
		if (sub === "type") return parts.length >= 3;
		return false;
	}
	if (ALLOWED_TUNE_DIRECTIVES.has(first)) {
		return parts.length === 2;
	}
	return false;
};

const safeCustomGlobalDirectiveSchema = z
	.string()
	.max(500)
	.refine(
		isSafeHaproxyCustomDirective,
		"Directive is not permitted in HAProxy custom tuning",
	);

const safeCustomDefaultsDirectiveSchema = z
	.string()
	.max(500)
	.refine(
		(line) =>
			isSafeHaproxyCustomDirective(line) &&
			!line.trim().toLowerCase().startsWith("hard-stop-after") &&
			!line.trim().toLowerCase().startsWith("tune."),
		"Directive is not permitted in HAProxy defaults custom tuning",
	);

export const haproxyTuningSchema = z.object({
	...haproxyLimitsSchema.shape,
	maxconn: z.number().int().min(100).max(1_000_000).default(20000),
	nbthread: z.number().int().min(0).max(128).default(0),
	http3: z.boolean().default(true),
	defaultBalance: z
		.enum(["leastconn", "roundrobin", "source", "uri", "first", "random"])
		.default("leastconn"),
	timeoutConnect: z.string().regex(DURATION_REGEX).default("5s"),
	timeoutClient: z.string().regex(DURATION_REGEX).default("60s"),
	timeoutServer: z.string().regex(DURATION_REGEX).default("60s"),
	timeoutTunnel: z.string().regex(DURATION_REGEX).default("1h"),
	timeoutHttpRequest: z.string().regex(DURATION_REGEX).default("10s"),
	timeoutHttpKeepAlive: z.string().regex(DURATION_REGEX).default("10s"),
	tlsMinVersion: z.enum(["TLSv1.2", "TLSv1.3"]).default("TLSv1.2"),
	enableCompression: z.boolean().default(true),
	enableSecurityHeaders: z.boolean().default(true),
	hstsMaxAge: z.number().int().min(0).max(63_072_000).default(0),
	customGlobal: z.array(safeCustomGlobalDirectiveSchema).max(50).optional(),
	customDefaults: z.array(safeCustomDefaultsDirectiveSchema).max(50).optional(),
});

export type HaproxyTuningConfig = z.infer<typeof haproxyTuningSchema>;

export const DEFAULT_HAPROXY_TUNING: HaproxyTuningConfig =
	haproxyTuningSchema.parse({});

export interface HaproxyRuntimeStatus {
	engine: "haproxy";
	haproxy: {
		running: boolean;
		pid: number;
		version: string;
		startedAt: string;
		reloadCount: number;
		lastReloadAt: string;
		lastError?: string;
		configHash: string;
		info?: Record<string, string>;
	};
	routers: number;
	services: number;
	middlewares: number;
	certificates: {
		total: number;
		acme: number;
		custom: number;
		domains: string[];
		lastError?: string;
	};
	tuning: HaproxyTuningConfig;
	warnings: string[];
}

export const haproxyTuningFilePath = (serverId?: string | null) =>
	path.join(paths(!!serverId).DYNAMIC_TRAEFIK_PATH, "haproxy-tuning.yml");

export const readHaproxyTuning = async (
	serverId?: string | null,
): Promise<HaproxyTuningConfig> => {
	const file = haproxyTuningFilePath(serverId);
	let raw = "";
	if (serverId) {
		const { stdout } = await execAsyncRemote(
			serverId,
			`if [ -e ${quote([file])} ]; then cat ${quote([file])}; fi`,
		);
		raw = stdout;
	} else {
		try {
			raw = await fsp.readFile(file, "utf8");
		} catch (error) {
			if ((error as NodeJS.ErrnoException).code !== "ENOENT") throw error;
		}
	}
	// A failed read must not offer a form full of defaults that could overwrite
	// a live policy. Keep raw YAML and parser diagnostics out of the response.
	try {
		return haproxyTuningSchema.parse(parse(raw) ?? {});
	} catch {
		throw new Error(
			"Invalid haproxy-tuning.yml. Correct the file before editing it here.",
		);
	}
};

export const writeHaproxyTuning = async (
	input: HaproxyTuningConfig,
	serverId?: string | null,
): Promise<HaproxyTuningConfig> => {
	const validated = haproxyTuningSchema.parse(input);
	const yamlStr = stringify(validated);
	const file = haproxyTuningFilePath(serverId);
	const tmp = `${file}.${process.pid}.${Date.now()}.${Math.random().toString(36).slice(2, 8)}.tmp`;

	if (serverId) {
		const dir = path.dirname(file);
		await execAsyncRemote(
			serverId,
			`mkdir -p ${quote([dir])} && (cat > ${quote([tmp])} && mv ${quote([tmp])} ${quote([file])}) || (rm -f ${quote([tmp])}; exit 1)`,
			undefined,
			yamlStr,
		);
		return validated;
	}

	await fsp.mkdir(path.dirname(file), { recursive: true });
	try {
		await fsp.writeFile(tmp, yamlStr, "utf8");
		await fsp.rename(tmp, file);
	} catch (error) {
		await fsp.unlink(tmp).catch(() => {});
		throw error;
	}
	return validated;
};

export const resolveActiveProxyContainerName = async (
	serverId?: string,
): Promise<string> => {
	const candidates = Array.from(
		new Set([
			PROXY_CONTAINER_NAME,
			HAPROXY_CONTAINER_NAME,
			LEGACY_TRAEFIK_CONTAINER_NAME,
		]),
	).join(" ");
	const cmd = `
for name in ${candidates}; do
	if docker service inspect "$name" >/dev/null 2>&1; then
		if [ -n "$(docker service ps "$name" --filter desired-state=running --format '{{.CurrentState}}' 2>/dev/null | grep -i '^Running')" ]; then
			echo "$name"
			exit 0
		fi
	elif [ "$(docker container inspect -f '{{.State.Running}}' "$name" 2>/dev/null)" = "true" ]; then
		echo "$name"
		exit 0
	fi
done
for name in ${candidates}; do
	if docker service inspect "$name" >/dev/null 2>&1 || docker container inspect "$name" >/dev/null 2>&1; then
		echo "$name"
		exit 0
	fi
done
echo "${PROXY_CONTAINER_NAME}"`;
	try {
		const { stdout } = serverId
			? await execAsyncRemote(serverId, cmd, undefined, undefined, {
					timeoutMs: 15_000,
				})
			: await execAsync(cmd, { timeout: 15_000 });
		return stdout.trim() || PROXY_CONTAINER_NAME;
	} catch {
		return PROXY_CONTAINER_NAME;
	}
};

const runInProxyContainer = async (innerCmd: string, serverId?: string) => {
	const cmd = `
cid=$(docker ps -q --filter "name=^/?${HAPROXY_CONTAINER_NAME}(\\.|$)" --filter "status=running" | head -n 1)
if [ -z "$cid" ]; then
	cid=$(docker ps -q --filter "name=^/?${LEGACY_TRAEFIK_CONTAINER_NAME}(\\.|$)" --filter "status=running" | head -n 1)
fi
if [ -z "$cid" ]; then
	echo "__NOT_RUNNING__"
	exit 0
fi
docker exec "$cid" sh -c ${quote([innerCmd])}`;
	try {
		const { stdout } = serverId
			? await execAsyncRemote(serverId, cmd, undefined, undefined, {
					timeoutMs: 15_000,
				})
			: await execAsync(cmd, {
					timeout: 15_000,
					maxBuffer: 16 * 1024 * 1024,
				});
		return stdout;
	} catch {
		return "__UNAVAILABLE__";
	}
};

const redactStealthTokensInConfig = (cfg: string): string =>
	cfg.replace(
		/^([ \t]*acl[ \t]+(?:__stealth_magic_path|__stealth_valid_cookie)\b.*)$/gm,
		(line) => {
			const match = line.match(
				/^([ \t]*acl[ \t]+(?:__stealth_magic_path|__stealth_valid_cookie)[ \t]+[^\s]+(?:[ \t]+-[a-zA-Z]+)*)[ \t]+.+$/,
			);
			return match ? `${match[1]} [REDACTED]` : line;
		},
	);

export const getHaproxyRuntimeStatus = async (
	serverId?: string,
): Promise<HaproxyRuntimeStatus | null> => {
	const out = await runInProxyContainer(
		'/usr/local/bin/dokploy-haproxy-ctrl -status 2>/dev/null || wget -qO- http://127.0.0.1:9402/api/haproxy/status 2>/dev/null || echo "__UNAVAILABLE__"',
		serverId,
	);
	const trimmed = out.trim();
	if (
		!trimmed ||
		trimmed === "__NOT_RUNNING__" ||
		trimmed === "__UNAVAILABLE__"
	) {
		return null;
	}
	try {
		return JSON.parse(trimmed) as HaproxyRuntimeStatus;
	} catch {
		return null;
	}
};

export const readGeneratedHaproxyConfig = async (
	serverId?: string,
): Promise<string | null> => {
	const out = await runInProxyContainer(
		"cat /var/lib/dokploy-haproxy/haproxy.cfg 2>/dev/null || true",
		serverId,
	);
	const trimmed = out.trim();
	if (
		!trimmed ||
		trimmed === "__NOT_RUNNING__" ||
		trimmed === "__UNAVAILABLE__"
	) {
		return null;
	}
	return redactStealthTokensInConfig(out);
};
