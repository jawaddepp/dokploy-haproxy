import { z } from "zod";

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
