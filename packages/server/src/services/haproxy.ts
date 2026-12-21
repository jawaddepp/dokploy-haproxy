import fsp from "node:fs/promises";
import path from "node:path";
import { isDeepStrictEqual } from "node:util";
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
import {
	haproxyCoreTuningSchema,
	isValidHaproxyTimer,
} from "../utils/traefik/haproxy-limits";

const POSITIVE_INT_REGEX = /^[0-9]+$/;
const SAFE_ARG_REGEX = /^[A-Za-z0-9._:/+-]+$/;
const FORBIDDEN_CHAR_REGEX = /["'\\$%;`{}]/;

const ALLOWED_GLOBAL_NUMERIC_DIRECTIVES: Record<string, [number, number]> = {
	maxcompcpuusage: [0, 100],
	maxcomprate: [0, 2_147_483_647],
	maxpipes: [0, 2_147_483_647],
	"spread-checks": [0, 50],
	"ulimit-n": [1024, 2_147_483_647],
};

const ALLOWED_DEFAULTS_NUMERIC_DIRECTIVES: Record<string, [number, number]> = {
	retries: [0, 20],
};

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

// Shared defaults options safe for both HTTP and TCP frontends/backends (no httplog/tcplog/forwardfor).
const ALLOWED_OPTION_SUBTYPES = new Set([
	"dontlognull",
	"dontlog-normal",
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

const BOUNDED_TUNE_INT_DIRECTIVES: Record<string, [number, number]> = {
	"tune.bufsize": [4096, 1_048_576],
	"tune.maxrewrite": [512, 65_536],
	"tune.maxaccept": [1, 2_147_483_647],
	"tune.maxpollevents": [1, 2_147_483_647],
	"tune.rcvbuf.client": [1024, 2_147_483_647],
	"tune.rcvbuf.server": [1024, 2_147_483_647],
	"tune.sndbuf.client": [1024, 2_147_483_647],
	"tune.sndbuf.server": [1024, 2_147_483_647],
	"tune.pipesize": [4096, 2_147_483_647],
	"tune.http.maxhdr": [16, 32_767],
	"tune.http.cookielen": [16, 65_536],
	"tune.http.logurilen": [64, 65_536],
	"tune.h2.initial-window-size": [16_384, 2_147_483_647],
	"tune.h2.fe.initial-window-size": [16_384, 2_147_483_647],
	"tune.h2.be.initial-window-size": [16_384, 2_147_483_647],
	"tune.h2.max-concurrent-streams": [1, 2_147_483_647],
	"tune.h2.fe.max-concurrent-streams": [1, 2_147_483_647],
	"tune.h2.be.max-concurrent-streams": [1, 2_147_483_647],
	"tune.h2.header-table-size": [4096, 65_536],
	"tune.h2.fe.glitches-threshold": [1, 2_147_483_647],
	"tune.h2.be.glitches-threshold": [1, 2_147_483_647],
	"tune.h2.fe.max-rst-at-once": [1, 2_147_483_647],
	"tune.h2.fe.max-frames-at-once": [1, 2_147_483_647],
	"tune.h2.be.max-frames-at-once": [1, 2_147_483_647],
	"tune.h2.fe.max-total-streams": [1, 2_147_483_647],
	"tune.quic.fe.cc.max-frame-loss": [1, 2_147_483_647],
	"tune.quic.fe.stream.max-concurrent": [1, 2_147_483_647],
	"tune.quic.fe.sec.glitches-threshold": [1, 2_147_483_647],
	"tune.quic.fe.sec.retry-threshold": [1, 2_147_483_647],
	"tune.quic.sec.stateless-reset-rate": [1, 2_147_483_647],
	"tune.ssl.cachesize": [0, 2_147_483_647],
	"tune.ssl.lifetime": [1, 86_400 * 30],
	"tune.ssl.maxrecord": [512, 16_384],
	"tune.ssl.default-dh-param": [1024, 4096],
	"tune.comp.maxlevel": [1, 9],
	"tune.memory.hot-size": [0, 2_147_483_647],
	"tune.vars.global-max-size": [1024, 2_147_483_647],
	"tune.vars.proc-max-size": [1024, 2_147_483_647],
	"tune.vars.reqres-max-size": [1024, 2_147_483_647],
	"tune.vars.sess-max-size": [1024, 2_147_483_647],
	"tune.vars.txn-max-size": [1024, 2_147_483_647],
	"tune.stick-counters": [2, 100],
};

const ALLOWED_LISTENER_SHARDS = new Set([
	"by-process",
	"by-thread",
	"by-group",
]);

const ALLOWED_LISTENER_MULTI_QUEUE = new Set(["fair", "on", "off"]);

// Directives that existed in earlier Dokploy releases and were dropped in HAProxy 3.5.
const LEGACY_IGNORED_DIRECTIVES = new Set([
	"tune.quic.frontend.conn-tx-buffers.limit",
	"compression offload",
]);

const parseDirectiveParts = (line: string): string[] | "empty" | null => {
	// Trim and ignore comments BEFORE checking control chars so tab-indented comments match Go's sanitizer.
	const trimmed = line.trim();
	if (!trimmed || trimmed.startsWith("#")) {
		return "empty";
	}
	for (let i = 0; i < trimmed.length; i++) {
		const code = trimmed.charCodeAt(i);
		if (code < 0x20 || code === 0x7f) {
			return null;
		}
	}
	if (FORBIDDEN_CHAR_REGEX.test(trimmed)) {
		return null;
	}
	const parts = trimmed.split(/\s+/);
	if (
		parts.length === 0 ||
		parts.length > 48 ||
		!parts.every((p) => SAFE_ARG_REGEX.test(p))
	) {
		return null;
	}
	return parts;
};

const inBounds = (raw: string | undefined, bounds: [number, number]) => {
	if (!raw || !POSITIVE_INT_REGEX.test(raw)) return false;
	const value = Number(raw);
	return Number.isSafeInteger(value) && value >= bounds[0] && value <= bounds[1];
};

export const isSafeHaproxyGlobalDirective = (line: string): boolean => {
	const parts = parseDirectiveParts(line);
	if (parts === "empty") return true;
	if (!parts) return false;
	let first = (parts[0] ?? "").toLowerCase();
	if (first === "tune.quic.max-frame-loss") {
		first = "tune.quic.fe.cc.max-frame-loss";
	} else if (first === "tune.quic.frontend.max-idle-timeout") {
		first = "tune.quic.fe.max-idle-timeout";
	}
	const numBounds = ALLOWED_GLOBAL_NUMERIC_DIRECTIVES[first];
	if (numBounds) {
		return parts.length === 2 && inBounds(parts[1], numBounds);
	}
	const tuneBounds = BOUNDED_TUNE_INT_DIRECTIVES[first];
	if (tuneBounds) {
		return parts.length === 2 && inBounds(parts[1], tuneBounds);
	}
	if (
		first === "hard-stop-after" ||
		first === "tune.idletimer" ||
		first === "tune.quic.fe.max-idle-timeout"
	) {
		return parts.length === 2 && isValidHaproxyTimer(parts[1] ?? "", false);
	}
	if (first === "tune.quic.fe.tx.udp-gso") {
		const arg = (parts[1] ?? "").toLowerCase();
		return parts.length === 2 && (arg === "on" || arg === "off");
	}
	if (first === "tune.listener.default-shards") {
		if (parts.length !== 2) return false;
		const arg = (parts[1] ?? "").toLowerCase();
		return ALLOWED_LISTENER_SHARDS.has(arg) || inBounds(arg, [1, 64]);
	}
	if (first === "tune.listener.multi-queue") {
		return (
			parts.length === 2 &&
			ALLOWED_LISTENER_MULTI_QUEUE.has((parts[1] ?? "").toLowerCase())
		);
	}
	return false;
};

export const isSafeHaproxyDefaultsDirective = (line: string): boolean => {
	const parts = parseDirectiveParts(line);
	if (parts === "empty") return true;
	if (!parts) return false;
	const first = (parts[0] ?? "").toLowerCase();
	const numBounds = ALLOWED_DEFAULTS_NUMERIC_DIRECTIVES[first];
	if (numBounds) {
		return parts.length === 2 && inBounds(parts[1], numBounds);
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
			isValidHaproxyTimer(parts[2] ?? "", false)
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
		if (sub === "algo")
			return parts.length === 3 && (parts[2] ?? "").toLowerCase() === "gzip";
		if (sub === "minsize-res")
			return parts.length === 3 && inBounds(parts[2], [0, 10_485_760]);
		if (sub === "type") return parts.length >= 3;
		return false;
	}
	return false;
};

export const isSafeHaproxyCustomDirective = (line: string): boolean =>
	isSafeHaproxyGlobalDirective(line) || isSafeHaproxyDefaultsDirective(line);

const safeCustomGlobalDirectiveSchema = z
	.string()
	.max(500)
	.refine(
		isSafeHaproxyGlobalDirective,
		"Directive is not permitted in HAProxy global custom tuning",
	);

const safeCustomDefaultsDirectiveSchema = z
	.string()
	.max(500)
	.refine(
		isSafeHaproxyDefaultsDirective,
		"Directive is not permitted in HAProxy defaults custom tuning",
	);

export const haproxyTuningSchema = z.object({
	...haproxyCoreTuningSchema.shape,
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
	cloudflare?: {
		enabled: boolean;
		originLock: boolean;
		ipv4Count: number;
		ipv6Count: number;
		source: string;
		lastUpdated?: string;
		lastError?: string;
	};
	tuning: HaproxyTuningConfig;
	warnings: string[];
}

export const haproxyTuningFilePath = (serverId?: string | null) =>
	path.join(paths(!!serverId).DYNAMIC_TRAEFIK_PATH, "haproxy-tuning.yml");

const staticTraefikFilePath = (serverId?: string | null) =>
	path.join(paths(!!serverId).MAIN_TRAEFIK_PATH, "haproxy.yml");

const TIMEOUT_TUNING_KEYS = new Set([
	"timeoutConnect",
	"timeoutClient",
	"timeoutServer",
	"timeoutTunnel",
	"timeoutHttpRequest",
	"timeoutHttpKeepAlive",
]);

/**
 * Normalizes YAML-decoded tuning objects to match Go's yaml.v3 nil/omitted semantics:
 * - Null property values become undefined (inheriting lower layers/defaults)
 * - maxconn: 0 inherits the default (20000)
 * - Numeric timeout values (e.g. YAML `timeoutClient: 60000`) coerce to strings matching Go yaml.v3
 * - Known legacy removed directives are stripped on read so upgrades don't lock out the UI
 */
const normalizeDecodedTuning = (
	raw: unknown,
): Record<string, unknown> => {
	if (raw === null || raw === undefined) {
		return {};
	}
	if (typeof raw !== "object" || Array.isArray(raw)) {
		throw new Error("Tuning root must be a YAML mapping");
	}
	const out: Record<string, unknown> = {};
	for (const [k, v] of Object.entries(raw as Record<string, unknown>)) {
		if (v === null || v === undefined) {
			continue;
		}
		if (k === "maxconn" && v === 0) {
			continue;
		}
		if (TIMEOUT_TUNING_KEYS.has(k) && typeof v === "number" && Number.isFinite(v)) {
			out[k] = String(v);
			continue;
		}
		if (
			(k === "customGlobal" || k === "customDefaults") &&
			Array.isArray(v)
		) {
			out[k] = v.filter((entry) => {
				if (typeof entry !== "string") return true;
				const low = entry.trim().toLowerCase().replace(/\s+/g, " ");
				for (const legacy of LEGACY_IGNORED_DIRECTIVES) {
					if (low === legacy || low.startsWith(`${legacy} `)) {
						return false;
					}
				}
				return true;
			});
			continue;
		}
		out[k] = v;
	}
	return out;
};

type FileReadResult = { exists: true; content: string } | { exists: false };

const readRegularFileStrict = async (
	file: string,
	serverId?: string | null,
): Promise<FileReadResult> => {
	if (serverId) {
		const dir = path.dirname(file);
		const qFile = quote([file]);
		const qDir = quote([dir]);
		// Reject symlinks, non-regular files, and inaccessible parent directories instead of masking them as ENOENT.
		// Use `exec cat` so EACCES propagates cat's non-zero exit code instead of being masked by `exit 0`.
		const cmd = `
if [ -L ${qFile} ]; then echo "__SYMLINK__" >&2; exit 2; fi
if [ -f ${qFile} ]; then exec cat ${qFile}; fi
if [ -e ${qFile} ]; then echo "__NOT_REGULAR__" >&2; exit 2; fi
if [ -d ${qDir} ]; then
	if [ -r ${qDir} ] && [ -x ${qDir} ]; then exit 0; fi
	echo "__EACCES__" >&2; exit 13
fi
if LC_ALL=C ls -ld -- ${qFile} 2>&1 | grep -qi "permission denied"; then echo "__EACCES__" >&2; exit 13; fi
exit 0`;
		const { stdout } = await execAsyncRemote(
			serverId,
			cmd,
			undefined,
			undefined,
			{ timeoutMs: 15_000 },
		);
		if (!stdout) {
			// Distinguish empty existing regular file from missing file via explicit test only when stdout is empty.
			const check = await execAsyncRemote(
				serverId,
				`if [ -L ${qFile} ]; then echo "__SYMLINK__" >&2; exit 2; fi; if [ -f ${qFile} ]; then printf "1"; else printf "0"; fi`,
				undefined,
				undefined,
				{ timeoutMs: 15_000 },
			);
			return check.stdout.trim() === "1"
				? { exists: true, content: "" }
				: { exists: false };
		}
		return { exists: true, content: stdout };
	}

	let stats: Awaited<ReturnType<typeof fsp.lstat>>;
	try {
		stats = await fsp.lstat(file);
	} catch (error) {
		if ((error as NodeJS.ErrnoException).code === "ENOENT") {
			return { exists: false };
		}
		throw error;
	}
	if (stats.isSymbolicLink() || !stats.isFile()) {
		throw new Error(`Refusing to read non-regular tuning file: ${file}`);
	}
	return { exists: true, content: await fsp.readFile(file, "utf8") };
};

const readStaticHaproxyLayer = async (
	serverId?: string | null,
): Promise<Record<string, unknown>> => {
	const file = staticTraefikFilePath(serverId);
	try {
		const res = await readRegularFileStrict(file, serverId);
		if (!res.exists || !res.content.trim()) {
			return {};
		}
		const decoded = parse(res.content);
		if (
			decoded &&
			typeof decoded === "object" &&
			!Array.isArray(decoded) &&
			"haproxy" in decoded &&
			decoded.haproxy &&
			typeof decoded.haproxy === "object" &&
			!Array.isArray(decoded.haproxy)
		) {
			const normalized = normalizeDecodedTuning(decoded.haproxy);
			const parsed = haproxyTuningSchema.partial().safeParse(normalized);
			if (parsed.success) {
				return parsed.data;
			}
			// Keep individually valid static keys so a single invalid static entry never crashes writes
			// or falsely blames haproxy-tuning.yml.
			const safeLayer: Record<string, unknown> = {};
			for (const [key, value] of Object.entries(normalized)) {
				if (!Object.hasOwn(haproxyTuningSchema.shape, key)) continue;
				const fieldSchema =
					haproxyTuningSchema.shape[key as keyof typeof haproxyTuningSchema.shape];
				if (!fieldSchema) continue;
				const checked = fieldSchema.safeParse(value);
				if (checked.success) {
					safeLayer[key] = checked.data;
				}
			}
			return safeLayer;
		}
	} catch {
		// Static traefik.yml errors should not block editing haproxy-tuning.yml.
	}
	return {};
};

const readFileOverrideLayer = async (
	serverId?: string | null,
): Promise<{ exists: boolean; raw: Record<string, unknown> }> => {
	const file = haproxyTuningFilePath(serverId);
	const res = await readRegularFileStrict(file, serverId);
	if (!res.exists) {
		return { exists: false, raw: {} };
	}
	try {
		const decoded = parse(res.content);
		const normalized = normalizeDecodedTuning(decoded);
		// Validate the file's own keys against the partial schema so malformed entries always fail loudly.
		haproxyTuningSchema.partial().parse(normalized);
		return { exists: true, raw: normalized };
	} catch {
		throw new Error(
			"Invalid haproxy-tuning.yml. Correct the file before editing it here.",
		);
	}
};

export const readHaproxyTuning = async (
	serverId?: string | null,
): Promise<HaproxyTuningConfig> => {
	const [staticLayer, fileLayer] = await Promise.all([
		readStaticHaproxyLayer(serverId),
		readFileOverrideLayer(serverId),
	]);
	// Mirror Go controller precedence: defaults <- traefik.yml haproxy block <- haproxy-tuning.yml.
	// Keep raw YAML and parser diagnostics out of the error response.
	try {
		return haproxyTuningSchema.parse({
			...staticLayer,
			...fileLayer.raw,
		});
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
	const [staticLayer, existing] = await Promise.all([
		readStaticHaproxyLayer(serverId),
		readFileOverrideLayer(serverId),
	]);
	const existingFileKeys = new Set<string>(Object.keys(existing.raw));

	const staticEffective = haproxyTuningSchema.parse(staticLayer);
	const sparse: Record<string, unknown> = {};
	for (const key of Object.keys(validated) as (keyof HaproxyTuningConfig)[]) {
		const nextVal = validated[key];
		const baseVal = staticEffective[key];
		// Persist only keys that intentionally override the static/default base or were already present in haproxy-tuning.yml.
		// This prevents toggling one unrelated setting in the UI from masking traefik.yml's `haproxy:` policy with defaults.
		if (!isDeepStrictEqual(nextVal, baseVal) || existingFileKeys.has(key)) {
			if (nextVal !== undefined) {
				sparse[key] = nextVal;
			}
		}
	}

	const effective = haproxyTuningSchema.parse({
		...staticLayer,
		...sparse,
	});
	const yamlStr =
		Object.keys(sparse).length > 0 ? stringify(sparse) : "{}\n";
	const file = haproxyTuningFilePath(serverId);
	const tmp = `${file}.${process.pid}.${Date.now()}.${Math.random().toString(36).slice(2, 8)}.tmp`;

	if (serverId) {
		const dir = path.dirname(file);
		const b64 = Buffer.from(yamlStr, "utf8").toString("base64");
		const expectedBytes = Buffer.byteLength(yamlStr, "utf8");
		// Write via self-contained base64 decode + exact byte-length check so an abrupt SSH disconnect
		// can never commit a 0-byte or truncated haproxy-tuning.yml.
		await execAsyncRemote(
			serverId,
			`mkdir -p ${quote([dir])} && (printf '%s' ${quote([b64])} | base64 -d > ${quote([tmp])} && [ "$(wc -c < ${quote([tmp])} | tr -d ' ')" = "${expectedBytes}" ] && mv ${quote([tmp])} ${quote([file])}) || (rm -f ${quote([tmp])}; exit 1)`,
			undefined,
			undefined,
			{ timeoutMs: 15_000 },
		);
		return effective;
	}

	await fsp.mkdir(path.dirname(file), { recursive: true });
	try {
		await fsp.writeFile(tmp, yamlStr, "utf8");
		await fsp.rename(tmp, file);
	} catch (error) {
		await fsp.unlink(tmp).catch(() => {});
		throw error;
	}
	return effective;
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

const isSensitiveHeaderName = (name: string): boolean => {
	const lower = name.trim().replace(/^["']|["']$/g, "").toLowerCase();
	if (
		lower === "authorization" ||
		lower === "proxy-authorization" ||
		lower === "cookie" ||
		lower === "set-cookie" ||
		lower === "x-api-key"
	) {
		return true;
	}
	return (
		lower.includes("token") ||
		lower.includes("secret") ||
		lower.includes("key") ||
		lower.includes("password") ||
		lower.includes("auth")
	);
};

const splitHAProxyTokens = (line: string): string[] => {
	const tokens: string[] = [];
	let cur = "";
	let quoteChar = "";
	let escaped = false;
	for (let i = 0; i < line.length; i++) {
		const ch = line[i] ?? "";
		if (escaped) {
			cur += ch;
			escaped = false;
			continue;
		}
		if (ch === "\\" && quoteChar !== "'") {
			cur += ch;
			escaped = true;
			continue;
		}
		if (quoteChar) {
			cur += ch;
			if (ch === quoteChar) quoteChar = "";
			continue;
		}
		if (ch === '"' || ch === "'") {
			quoteChar = ch;
			cur += ch;
			continue;
		}
		if (ch === " " || ch === "\t") {
			if (cur.length > 0) {
				tokens.push(cur);
				cur = "";
			}
			continue;
		}
		cur += ch;
	}
	if (cur.length > 0) tokens.push(cur);
	return tokens;
};

const isSensitiveParamName = (name: string): boolean => {
	const lower = name.trim().toLowerCase();
	if (isSensitiveHeaderName(lower)) {
		return true;
	}
	return (
		lower.includes("pass") ||
		lower.includes("session") ||
		lower.includes("jwt") ||
		lower.includes("bearer") ||
		lower.includes("sig") ||
		lower.includes("cred")
	);
};

const indexUnescapedHash = (s: string): number => {
	for (let i = 0; i < s.length; i++) {
		if (s[i] === "\\" && i + 1 < s.length) {
			i++;
			continue;
		}
		if (s[i] === "#") {
			return i;
		}
	}
	return -1;
};

const redactUrlToken = (rawToken: string): { value: string; changed: boolean } => {
	let quoteChar = "";
	let inner = rawToken;
	if (
		rawToken.length >= 2 &&
		((rawToken.startsWith('"') && rawToken.endsWith('"')) ||
			(rawToken.startsWith("'") && rawToken.endsWith("'")))
	) {
		quoteChar = rawToken[0] ?? "";
		inner = rawToken.slice(1, -1);
	}
	let changed = false;
	const schemeIdx = inner.indexOf("://");
	if (schemeIdx >= 0) {
		const afterScheme = inner.slice(schemeIdx + 3);
		const slashIdx = afterScheme.search(/[/?]/);
		const hashIdx = indexUnescapedHash(afterScheme);
		const endAuth =
			slashIdx >= 0 && (hashIdx < 0 || slashIdx < hashIdx)
				? slashIdx
				: hashIdx;
		const authority = endAuth >= 0 ? afterScheme.slice(0, endAuth) : afterScheme;
		const rest = endAuth >= 0 ? afterScheme.slice(endAuth) : "";
		const atIdx = authority.lastIndexOf("@");
		if (atIdx >= 0) {
			inner = `${inner.slice(0, schemeIdx + 3)}redacted:redacted@${authority.slice(atIdx + 1)}${rest}`;
			changed = true;
		}
	}
	const qIdx = inner.indexOf("?");
	if (qIdx === -1) {
		return changed
			? { value: `${quoteChar}${inner}${quoteChar}`, changed: true }
			: { value: rawToken, changed: false };
	}
	const base = inner.slice(0, qIdx);
	const rawQuery = inner.slice(qIdx + 1);
	const hashIdx = indexUnescapedHash(rawQuery);
	const queryPart = hashIdx === -1 ? rawQuery : rawQuery.slice(0, hashIdx);
	const fragPart = hashIdx === -1 ? "" : rawQuery.slice(hashIdx);
	if (!queryPart) {
		return changed
			? { value: `${quoteChar}${inner}${quoteChar}`, changed: true }
			: { value: rawToken, changed: false };
	}
	// Fail closed on malformed percent-encoding inside query parameters.
	if (/%(?![0-9a-fA-F]{2})/.test(queryPart)) {
		return {
			value: `${quoteChar}${base}?[REDACTED]${fragPart}${quoteChar}`,
			changed: true,
		};
	}
	const redactedQuery = queryPart
		.split(/([&;])/)
		.map((part) => {
			if (part === "&" || part === ";" || !part) return part;
			const eqIdx = part.indexOf("=");
			if (eqIdx === -1) return part;
			const rawKey = part.slice(0, eqIdx);
			let decodedKey = rawKey;
			try {
				decodedKey = decodeURIComponent(rawKey.replace(/\+/g, " "));
			} catch {
				changed = true;
				return `${rawKey}=[REDACTED]`;
			}
			if (isSensitiveParamName(decodedKey)) {
				changed = true;
				return `${rawKey}=[REDACTED]`;
			}
			return part;
		})
		.join("");
	if (!changed) {
		return { value: rawToken, changed: false };
	}
	return {
		value: `${quoteChar}${base}?${redactedQuery}${fragPart}${quoteChar}`,
		changed: true,
	};
};

const redactStealthTokensInConfig = (cfg: string): string =>
	cfg
		.split("\n")
		.map((line) => {
			const trimmed = line.trim();
			const lower = trimmed.toLowerCase();
			const indent = line.slice(0, line.length - line.trimStart().length);
			if (
				lower.startsWith("acl __stealth_magic_path ") ||
				lower.startsWith("acl __stealth_valid_cookie ")
			) {
				const match = line.match(
					/^([ \t]*acl[ \t]+(?:__stealth_magic_path|__stealth_valid_cookie)[ \t]+[^\s]+(?:[ \t]+-[a-zA-Z]+)*)[ \t]+.+$/i,
				);
				return match ? `${match[1]} [REDACTED]` : line;
			}
			if (
				lower.startsWith("http-request ") ||
				lower.startsWith("http-response ")
			) {
				const match = line.match(
					/^([ \t]*http-(?:request|response)[ \t]+(?:set-header|add-header|replace-header|replace-value)[ \t]+)([^\s]+)([ \t]+.+)$/i,
				);
				if (match?.[2] && isSensitiveHeaderName(match[2])) {
					return `${match[1]}${match[2]} [REDACTED]`;
				}
				const tokens = splitHAProxyTokens(trimmed);
				const act = (tokens[1] ?? "").toLowerCase();
				if (
					act === "replace-header" &&
					(tokens[2] ?? "").toLowerCase() === "x-dokploy-redir" &&
					tokens.length >= 5
				) {
					const res = redactUrlToken(tokens[4] ?? "");
					if (res.changed) {
						tokens[4] = res.value;
						return `${indent}${tokens.join(" ")}`;
					}
				} else if (act === "replace-path" && tokens.length >= 4) {
					const res = redactUrlToken(tokens[3] ?? "");
					if (res.changed) {
						tokens[3] = res.value;
						return `${indent}${tokens.join(" ")}`;
					}
				} else if (
					act === "redirect" &&
					(tokens[2] ?? "").toLowerCase() === "location" &&
					tokens.length >= 4
				) {
					const res = redactUrlToken(tokens[3] ?? "");
					if (res.changed) {
						tokens[3] = res.value;
						return `${indent}${tokens.join(" ")}`;
					}
				} else if (act === "set-path" && tokens.length >= 3) {
					const res = redactUrlToken(tokens[2] ?? "");
					if (res.changed) {
						tokens[2] = res.value;
						return `${indent}${tokens.join(" ")}`;
					}
				}
				return line;
			}
			if (lower.startsWith("http-check send ")) {
				const tokens = splitHAProxyTokens(trimmed);
				let changed = false;
				for (let i = 0; i < tokens.length; i++) {
					const tok = (tokens[i] ?? "").toLowerCase();
					if (tok === "hdr" && i + 2 < tokens.length) {
						if (isSensitiveHeaderName(tokens[i + 1] ?? "")) {
							tokens[i + 2] = "[REDACTED]";
							changed = true;
						}
						i += 2;
					} else if (tok === "uri" && i + 1 < tokens.length) {
						const res = redactUrlToken(tokens[i + 1] ?? "");
						if (res.changed) {
							tokens[i + 1] = res.value;
							changed = true;
						}
						i += 1;
					}
				}
				return changed ? `${indent}${tokens.join(" ")}` : line;
			}
			if (lower.startsWith("acl ")) {
				const tokens = splitHAProxyTokens(trimmed);
				if (tokens.length >= 4) {
					const fetchExpr = tokens[2] ?? "";
					const isPresenceOnly =
						tokens.length === 5 &&
						(tokens[3] ?? "").toLowerCase() === "-m" &&
						(tokens[4] ?? "").toLowerCase() === "found";
					if (!isPresenceOnly) {
						const hdrMatch = fetchExpr.match(/^(?:req\.)?f?hdr\(([^)]+)\)/i);
						const cookMatch = fetchExpr.match(/^(?:req\.)?cook\(([^)]+)\)/i);
						const urlpMatch = fetchExpr.match(/^(?:urlp|url_param)\(([^)]+)\)/i);
						const shouldRedact =
							(hdrMatch?.[1] && isSensitiveHeaderName(hdrMatch[1])) ||
							Boolean(cookMatch?.[1]) ||
							(urlpMatch?.[1] && isSensitiveParamName(urlpMatch[1]));
						if (shouldRedact) {
							const sepIdx = line.indexOf(" -- ");
							if (sepIdx >= 0) {
								return `${line.slice(0, sepIdx + 4)}[REDACTED]`;
							}
							return `${indent}${tokens.slice(0, 3).join(" ")} [REDACTED]`;
						}
					}
				}
			}
			return line;
		})
		.join("\n");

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
		"wget -qO- http://127.0.0.1:9402/api/haproxy/config 2>/dev/null || cat /var/lib/dokploy-haproxy/haproxy.cfg 2>/dev/null || true",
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
