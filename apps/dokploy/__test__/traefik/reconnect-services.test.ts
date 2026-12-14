import { reconnectServicesToTraefik } from "@dokploy/server/services/settings";
import { beforeEach, describe, expect, it, vi } from "vitest";

const mocks = vi.hoisted(() => ({
	findMany: vi.fn(),
	execAsync: vi.fn(),
	execAsyncRemote: vi.fn(),
}));

vi.mock("@dokploy/server/db", () => ({
	db: {
		query: {
			compose: {
				findMany: mocks.findMany,
			},
		},
	},
}));

vi.mock("@dokploy/server/utils/process/execAsync", () => ({
	execAsync: mocks.execAsync,
	execAsyncRemote: mocks.execAsyncRemote,
}));

describe("reconnectServicesToTraefik", () => {
	beforeEach(() => {
		vi.clearAllMocks();
		mocks.findMany.mockResolvedValue([]);
	});

	it("does not execute an empty local command when no isolated deployments exist", async () => {
		await reconnectServicesToTraefik();

		expect(mocks.execAsync).not.toHaveBeenCalled();
	});

	it("does not execute an empty remote command when no isolated deployments exist", async () => {
		await reconnectServicesToTraefik("server-id");

		expect(mocks.execAsyncRemote).not.toHaveBeenCalled();
	});

	it("reconnects isolated deployments to the local Traefik network", async () => {
		mocks.findMany.mockResolvedValue([
			{ appName: "first-compose" },
			{ appName: "second-compose" },
		]);

		await reconnectServicesToTraefik();

		expect(mocks.execAsync).toHaveBeenCalledOnce();
		expect(mocks.execAsync).toHaveBeenCalledWith(
			'for cid in $(docker ps --filter "name=^/?dokploy-haproxy(\\.|$)" -q) $(docker ps --filter "name=^/?dokploy-traefik(\\.|$)" -q); do docker network connect first-compose "$cid" >/dev/null 2>&1 || true; done\n' +
				'for cid in $(docker ps --filter "name=^/?dokploy-haproxy(\\.|$)" -q) $(docker ps --filter "name=^/?dokploy-traefik(\\.|$)" -q); do docker network connect second-compose "$cid" >/dev/null 2>&1 || true; done\n',
		);
		expect(mocks.execAsyncRemote).not.toHaveBeenCalled();
	});

	it("reconnects isolated deployments on a remote server", async () => {
		mocks.findMany.mockResolvedValue([{ appName: "remote-compose" }]);

		await reconnectServicesToTraefik("server-id");

		expect(mocks.execAsyncRemote).toHaveBeenCalledOnce();
		expect(mocks.execAsyncRemote).toHaveBeenCalledWith(
			"server-id",
			'for cid in $(docker ps --filter "name=^/?dokploy-haproxy(\\.|$)" -q) $(docker ps --filter "name=^/?dokploy-traefik(\\.|$)" -q); do docker network connect remote-compose "$cid" >/dev/null 2>&1 || true; done\n',
		);
		expect(mocks.execAsync).not.toHaveBeenCalled();
	});
});
