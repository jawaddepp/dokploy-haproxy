import fs from "node:fs";
import path from "node:path";
import { paths } from "@dokploy/server/constants";
import {
	getWebServerSettings,
	updateWebServerSettings,
} from "@dokploy/server/services/web-server-settings";
import { scheduledJobs, scheduleJob } from "node-schedule";
import { quote } from "shell-quote";
import { execAsync } from "../process/execAsync";

const LOG_CLEANUP_JOB_NAME = "access-log-cleanup";
let cleanupInFlight = false;

export const startLogCleanup = async (
	cronExpression = "0 0 * * *",
): Promise<boolean> => {
	try {
		const existingJob = scheduledJobs[LOG_CLEANUP_JOB_NAME];
		if (existingJob) {
			existingJob.cancel();
		}

		const job = scheduleJob(LOG_CLEANUP_JOB_NAME, cronExpression, async () => {
			if (cleanupInFlight) return;
			cleanupInFlight = true;
			const { DYNAMIC_TRAEFIK_PATH } = paths();
			const accessLogPath = path.join(DYNAMIC_TRAEFIK_PATH, "access.log");
			const tmpPath = `${accessLogPath}.${process.pid}.${Date.now()}.tmp`;
			try {
				if (!fs.existsSync(accessLogPath)) {
					console.error("Access log file does not exist");
					return;
				}

				// In-place rewrite: `mv` changes the inode and breaks file bind mounts.
				const quotedLog = quote([accessLogPath]);
				const quotedTmp = quote([tmpPath]);
				await execAsync(
					`(tail -n 1000 ${quotedLog} > ${quotedTmp} && cat ${quotedTmp} > ${quotedLog}); rc=$?; rm -f ${quotedTmp}; exit $rc`,
					{ timeout: 30_000 },
				);

				// Proxy can run as dokploy-haproxy or legacy dokploy-traefik (standalone or swarm task).
				const { stdout: containerId } = await execAsync(
					'docker ps -q --filter "name=^/?dokploy-haproxy(\\.|$)" --filter "status=running" | head -n 1; docker ps -q --filter "name=^/?dokploy-traefik(\\.|$)" --filter "status=running" | head -n 1',
					{ timeout: 15_000 },
				);
				const proxyContainerId = containerId.trim().split("\n")[0]?.trim();
				if (!proxyContainerId) {
					console.error("Proxy container not found, skipping log reopen");
					return;
				}
				await execAsync(
					`docker kill --signal=USR1 ${quote([proxyContainerId])}`,
					{ timeout: 15_000 },
				);
			} catch (error) {
				console.error("Error during log cleanup:", error);
			} finally {
				cleanupInFlight = false;
			}
		});

		if (!job) {
			return false;
		}

		await updateWebServerSettings({
			logCleanupCron: cronExpression,
		});

		return true;
	} catch (error) {
		console.error("Error starting log cleanup:", error);
		return false;
	}
};

export const stopLogCleanup = async (): Promise<boolean> => {
	try {
		const existingJob = scheduledJobs[LOG_CLEANUP_JOB_NAME];
		if (existingJob) {
			existingJob.cancel();
		}

		// Update database
		await updateWebServerSettings({
			logCleanupCron: null,
		});

		return true;
	} catch (error) {
		console.error("Error stopping log cleanup:", error);
		return false;
	}
};

export const getLogCleanupStatus = async (): Promise<{
	enabled: boolean;
	cronExpression: string | null;
}> => {
	const settings = await getWebServerSettings();
	const cronExpression = settings?.logCleanupCron ?? null;
	return {
		enabled: cronExpression !== null,
		cronExpression,
	};
};
