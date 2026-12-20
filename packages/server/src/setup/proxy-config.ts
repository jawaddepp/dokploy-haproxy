export type ProxyEngine = "haproxy" | "traefik";

export const PROXY_ENGINE: ProxyEngine =
	process.env.DOKPLOY_PROXY_ENGINE?.toLowerCase() === "traefik"
		? "traefik"
		: "haproxy";

export const HAPROXY_IMAGE =
	process.env.HAPROXY_IMAGE || "ghcr.io/jawaddepp/dokploy-haproxy/proxy";
const parsedNofile = process.env.HAPROXY_NOFILE
	? Number.parseInt(process.env.HAPROXY_NOFILE, 10)
	: Number.NaN;
export const HAPROXY_NOFILE =
	Number.isInteger(parsedNofile) && parsedNofile >= 0
		? parsedNofile
		: 1_048_576;
export const HAPROXY_CONTAINER_SYSCTLS: Record<string, string> =
	process.env.DOKPLOY_SKIP_SYSCTL === "1"
		? {}
		: {
				"net.core.somaxconn": "65535",
				"net.ipv4.tcp_syncookies": "1",
				"net.ipv4.tcp_max_syn_backlog": "65535",
				"net.ipv4.tcp_fastopen": "3",
				"net.ipv4.tcp_slow_start_after_idle": "0",
				"net.ipv4.tcp_tw_reuse": "1",
				"net.ipv4.ip_local_port_range": "16384 65535",
			};
export const HAPROXY_VERSION = process.env.HAPROXY_VERSION || "3.5.1";
export const TRAEFIK_VERSION = process.env.TRAEFIK_VERSION || "3.8.0";

export const LEGACY_TRAEFIK_CONTAINER_NAME = "dokploy-traefik";
export const HAPROXY_CONTAINER_NAME = "dokploy-haproxy";

export const PROXY_CONTAINER_NAME =
	PROXY_ENGINE === "haproxy"
		? HAPROXY_CONTAINER_NAME
		: LEGACY_TRAEFIK_CONTAINER_NAME;

export const NEXT_PROXY_CONTAINER_NAME = `${PROXY_CONTAINER_NAME}-next`;
export const PREVIOUS_PROXY_CONTAINER_NAME = `${PROXY_CONTAINER_NAME}-previous`;

const parseImageRepoAndTag = (image: string) => {
	const withoutDigest = image.split("@")[0] ?? "";
	const tagIdx = withoutDigest.lastIndexOf(":");
	if (tagIdx === -1 || withoutDigest.slice(tagIdx).includes("/")) {
		return { repository: withoutDigest, tag: null };
	}
	return {
		repository: withoutDigest.slice(0, tagIdx),
		tag: withoutDigest.slice(tagIdx + 1) || null,
	};
};

export const getProxyImageName = () => {
	if (PROXY_ENGINE === "haproxy") {
		if (process.env.HAPROXY_IMAGE_FULL) {
			return process.env.HAPROXY_IMAGE_FULL;
		}
		return `${HAPROXY_IMAGE}:${HAPROXY_VERSION}`;
	}
	return `traefik:v${TRAEFIK_VERSION}`;
};

export const getProxyRecommendedVersion = () => {
	if (PROXY_ENGINE === "haproxy") {
		if (process.env.HAPROXY_IMAGE_FULL) {
			const { tag } = parseImageRepoAndTag(process.env.HAPROXY_IMAGE_FULL);
			if (tag) {
				return tag.replace(/^v/i, "");
			}
		}
		return HAPROXY_VERSION;
	}
	return TRAEFIK_VERSION;
};

export const getOfficialProxyRepositories = (): string[] => {
	const repos = new Set<string>([
		HAPROXY_IMAGE,
		"dokploy-haproxy",
		"dokploy/dokploy-haproxy",
		"docker.io/dokploy/dokploy-haproxy",
		"ghcr.io/dokploy/dokploy-haproxy",
		"ghcr.io/jawaddepp/dokploy-haproxy/proxy",
		"ghcr.io/jawaddepp/dokploy-haproxy",
		"traefik",
		"library/traefik",
		"docker.io/traefik",
		"docker.io/library/traefik",
	]);
	if (process.env.HAPROXY_IMAGE_FULL) {
		const { repository } = parseImageRepoAndTag(process.env.HAPROXY_IMAGE_FULL);
		if (repository) {
			repos.add(repository);
		}
	}
	return [...repos];
};

export const OFFICIAL_PROXY_REPOSITORIES = getOfficialProxyRepositories();
