import { createFileRoute, redirect } from "@tanstack/react-router";

// Legacy bookmark/link redirect after renaming /dashboard/traefik -> /dashboard/haproxy.
export const Route = createFileRoute("/dashboard/traefik")({
	validateSearch: (search: Record<string, unknown>): { serverId?: string } => ({
		serverId: typeof search.serverId === "string" ? search.serverId : undefined,
	}),
	beforeLoad: ({ search }) => {
		throw redirect({
			to: "/dashboard/haproxy",
			search,
			replace: true,
		});
	},
});
