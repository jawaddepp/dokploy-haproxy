import { z } from "zod";

export const HAPROXY_DURATION_REGEX = /^[0-9]+(us|ms|s|m|h|d)?$/;

const DURATION_MS_FACTORS: Record<string, number> = {
	us: 0.001,
	ms: 1,
	s: 1000,
	m: 60_000,
	h: 3_600_000,
	d: 86_400_000,
};

const MAX_HAPROXY_TIMER_MS = 2_147_483_647;

/**
 * Validates a HAProxy duration within its signed 32-bit millisecond ceiling (~24.85d).
 * Top-level Traefik-style timeouts treat bare numbers as seconds; native HAProxy custom directives treat them as ms.
 */
export const isValidHaproxyTimer = (
	value: string,
	bareIsSeconds = false,
): boolean => {
	const trimmed = value.trim();
	const match = HAPROXY_DURATION_REGEX.exec(trimmed);
	if (!match) return false;
	const unit = match[1] ?? (bareIsSeconds ? "s" : "ms");
	const factor = DURATION_MS_FACTORS[unit] ?? 1;
	const numeric = Number.parseInt(trimmed, 10);
	return Number.isFinite(numeric) && numeric * factor <= MAX_HAPROXY_TIMER_MS;
};

export const haproxyTimeoutSchema = z
	.string()
	.trim()
	.refine(
		(v) => isValidHaproxyTimer(v, true),
		"Enter a valid duration (e.g. 5s, 60s, 1h) up to 24d.",
	);

export const haproxyBalanceSchema = z.enum([
	"leastconn",
	"roundrobin",
	"source",
	"uri",
	"first",
	"random",
	"static-rr",
]);

export const haproxyTlsMinVersionSchema = z.enum(["TLSv1.2", "TLSv1.3"]);

const connections = z.number().int().min(0).max(1_000_000);
const perTenSeconds = z.number().int().min(0).max(10_000_000);

export const trustedProxySchema = z
	.string()
	.trim()
	.max(64)
	.pipe(z.union([z.ipv4(), z.ipv6(), z.cidrv4(), z.cidrv6()]));

export const haproxyLimitsSchema = z.object({
	maxServerConn: connections.default(8192),
	enableFloodProtection: z.boolean().default(true),
	floodTableSize: z.number().int().min(1024).max(1_000_000).default(100_000),
	maxConnPerIP: connections.default(1024),
	connRatePerIP: perTenSeconds.default(3000),
	httpReqRatePerIP: perTenSeconds.default(20_000),
	httpErrRatePerIP: perTenSeconds.default(2000),
	trustedProxies: z.array(trustedProxySchema).max(256).default([]),
});

export const haproxyCoreTuningSchema = z.object({
	...haproxyLimitsSchema.shape,
	cloudflareMode: z.boolean().default(false),
	cloudflareOriginLock: z.boolean().default(false),
	maxconn: z.number().int().min(100).max(1_000_000).default(20000),
	nbthread: z.number().int().min(0).max(1024).default(0),
	http3: z.boolean().default(true),
	defaultBalance: haproxyBalanceSchema.default("leastconn"),
	timeoutConnect: haproxyTimeoutSchema.default("5s"),
	timeoutClient: haproxyTimeoutSchema.default("60s"),
	timeoutServer: haproxyTimeoutSchema.default("60s"),
	timeoutTunnel: haproxyTimeoutSchema.default("1h"),
	timeoutHttpRequest: haproxyTimeoutSchema.default("10s"),
	timeoutHttpKeepAlive: haproxyTimeoutSchema.default("10s"),
	tlsMinVersion: haproxyTlsMinVersionSchema.default("TLSv1.2"),
	enableCompression: z.boolean().default(true),
	enableSecurityHeaders: z.boolean().default(true),
	hstsMaxAge: z.number().int().min(0).max(63_072_000).default(0),
});
