import fs from "node:fs";
import path from "node:path";
import {
	assertServerAccess,
	CLEANUP_CRON_JOB,
	checkGPUStatus,
	checkPortInUse,
	checkPostgresHealth,
	checkTraefikHealth,
	cleanupAll,
	cleanupAllBackground,
	cleanupBuilders,
	cleanupContainers,
	cleanupImages,
	cleanupSystem,
	cleanupVolumes,
	DEFAULT_UPDATE_DATA,
	findServerById,
	findShadowedHostsSafely,
	findShadowedLetsEncryptHosts,
	getDockerDiskUsage,
	getDockerResourceType,
	getDokployImageTag,
	getHaproxyRuntimeStatus,
	getLogCleanupStatus,
	getPostHogKey,
	getTraefikOverview,
	getUpdateData,
	getWebServerSettings,
	IS_CLOUD,
	isAdminPresent,
	isPanelPortPublished,
	isRequestFromPanelHost,
	PANEL_PORT_RECOVERY_COMMAND,
	POSTHOG_HOST,
	PROXY_CONTAINER_NAME,
	parseRawConfig,
	paths,
	prepareEnvironmentVariables,
	processLogs,
	pullTraefikImage,
	readConfig,
	readConfigInPath,
	readDirectory,
	readEnvironmentVariableList,
	readEnvironmentVariables,
	readGeneratedHaproxyConfig,
	readHaproxyTuning,
	readMainConfig,
	readMonitoringConfig,
	readPorts,
	recreateDirectory,
	reloadDockerResource,
	removeShadowedLetsEncryptCertificates,
	resolveActiveProxyContainerName,
	sendDockerCleanupNotifications,
	setupGPUSupport,
	spawnAsync,
	startLogCleanup,
	stopLogCleanup,
	togglePanelPort,
	updateLetsEncryptEmail,
	updateServerById,
	updateServerTraefik,
	updateWebServerSettings,
	writeConfig,
	writeHaproxyTuning,
	writeMainConfig,
	writeTraefikConfigInPath,
	writeTraefikSetup,
} from "@dokploy/server";
import { db } from "@dokploy/server/db";
import { haproxyTuningSchema } from "@dokploy/server/services/haproxy";
import { checkPermission } from "@dokploy/server/services/permission";
import { TRPCError } from "@trpc/server";
import { eq, sql } from "drizzle-orm";
import { scheduledJobs, scheduleJob } from "node-schedule";
import { parse, stringify } from "yaml";
import { z } from "zod";
import { audit } from "@/server/api/utils/audit";
import {
	apiAssignDomain,
	apiEnableDashboard,
	apiModifyTraefikConfig,
	apiReadStatsLogs,
	apiReadTraefikConfig,
	apiSaveSSHKey,
	apiServerSchema,
	apiTraefikConfig,
	apiUpdateDockerCleanup,
	apiUpdateWebServerBuildsConcurrency,
	projects,
	server,
} from "@/server/db/schema";
import { cleanAllDeploymentQueue } from "@/server/queues/queueSetup";
import { removeJob, schedule } from "@/server/utils/backup";
import packageInfo from "../../../package.json";
import { appRouter } from "../root";
import {
	adminProcedure,
	createTRPCRouter,
	enterpriseProcedure,
	protectedProcedure,
	publicProcedure,
	requireSensitiveVerification,
	withPermission,
} from "../trpc";

const getProxyLabel = () =>
	process.env.DOKPLOY_PROXY_ENGINE?.trim().toLowerCase() === "traefik"
		? "Traefik"
		: "HAProxy";

const stripImageTagOrDigest = (image: string): string => {
	const reference = image.trim().split("@")[0] ?? "";
	const tagStart = reference.lastIndexOf(":");
	if (tagStart === -1 || reference.slice(tagStart).includes("/")) {
		return reference;
	}
	return reference.slice(0, tagStart);
};

/**
 * Confines a caller-supplied proxy config file path to the proxy configuration
 * directory (MAIN_TRAEFIK_PATH). Rejects control characters, traversal outside
 * the base directory, and local symlink escapes.
 */
const resolveTraefikFilePath = (
	filePath: string,
	serverId?: string | null,
): string => {
	const proxyLabel = getProxyLabel();
	if (/[\x00-\x1f\x7f]/.test(filePath)) {
		throw new TRPCError({
			code: "BAD_REQUEST",
			message: `Invalid path: file must be inside the ${proxyLabel} configuration directory`,
		});
	}
	const { MAIN_TRAEFIK_PATH } = paths(!!serverId);
	const base = path.resolve(MAIN_TRAEFIK_PATH);
	const resolved = path.resolve(base, filePath);
	if (resolved !== base && !resolved.startsWith(`${base}${path.sep}`)) {
		throw new TRPCError({
			code: "BAD_REQUEST",
			message: `Invalid path: file must be inside the ${proxyLabel} configuration directory`,
		});
	}
	if (!serverId && fs.existsSync(base)) {
		const realBase = fs.realpathSync(base);
		try {
			if (fs.lstatSync(resolved).isSymbolicLink()) {
				throw new TRPCError({
					code: "BAD_REQUEST",
					message: `Invalid path: symlinks are not allowed inside the ${proxyLabel} configuration directory`,
				});
			}
		} catch (err) {
			if (err instanceof TRPCError) throw err;
			// Target does not exist yet — fall through to verify its nearest existing ancestor.
		}
		let probe = resolved;
		while (!fs.existsSync(probe)) {
			const parent = path.dirname(probe);
			if (parent === probe) break;
			probe = parent;
		}
		if (fs.existsSync(probe)) {
			const realProbe = fs.realpathSync(probe);
			if (
				realProbe !== realBase &&
				!realProbe.startsWith(`${realBase}${path.sep}`)
			) {
				throw new TRPCError({
					code: "BAD_REQUEST",
					message: `Invalid path: file must be inside the ${proxyLabel} configuration directory`,
				});
			}
		}
	}
	return resolved;
};

const isSensitiveProxyKeyFile = (resolvedPath: string): boolean => {
	const normalized = resolvedPath.replace(/\\/g, "/").toLowerCase();
	const base = path.posix.basename(normalized);
	if (
		base === "acme.json" ||
		base === "access.log" ||
		base.endsWith(".key") ||
		base.endsWith(".pem")
	) {
		return true;
	}
	return normalized.includes("/certificates/");
};

const resolveSafeOpenApiHost = (rawHost: string | undefined): string => {
	if (!rawHost) return "localhost:3000";
	const trimmed = rawHost.trim();
	if (!trimmed || /[\s\x00-\x1f\x7f]/.test(trimmed)) return "localhost:3000";
	try {
		const parsed = new URL(`http://${trimmed}`);
		if (
			parsed.pathname !== "/" ||
			parsed.search !== "" ||
			parsed.hash !== "" ||
			parsed.username !== "" ||
			parsed.password !== ""
		) {
			return "localhost:3000";
		}
		return parsed.host;
	} catch {
		return "localhost:3000";
	}
};

const traefikUpdateLocks = new Map<string, symbol>();
const traefikUpdateErrors = new Map<string, string>();

export const settingsRouter = createTRPCRouter({
	getWebServerSettings: protectedProcedure.query(async ({ ctx }) => {
		if (IS_CLOUD) {
			return null;
		}
		const current = await getWebServerSettings();
		if (!current) {
			return current;
		}
		const { sshPrivateKey: _, ...settings } = current;
		if (ctx.user.role === "owner" || ctx.user.role === "admin") {
			return settings;
		}
		const { metricsConfig } = settings;
		return {
			...settings,
			metricsConfig: {
				...metricsConfig,
				server: { ...metricsConfig.server, token: "" },
			},
		};
	}),
	reloadServer: adminProcedure.mutation(async ({ ctx }) => {
		if (IS_CLOUD) {
			return true;
		}
		await audit(ctx, {
			action: "reload",
			resourceType: "settings",
			resourceName: "dokploy",
		});
		await reloadDockerResource("dokploy");
		return true;
	}),
	cleanAllDeploymentQueue: adminProcedure.mutation(async ({ ctx }) => {
		if (IS_CLOUD) {
			return true;
		}
		const result = cleanAllDeploymentQueue();
		await audit(ctx, {
			action: "update",
			resourceType: "settings",
			resourceName: "clean-deployment-queue",
		});
		return result;
	}),
	reloadTraefik: adminProcedure
		.input(apiServerSchema)
		.mutation(async ({ input, ctx }) => {
			await assertServerAccess(ctx.session, input?.serverId);
			const proxyName = await resolveActiveProxyContainerName(input?.serverId);
			// Run in background so the request returns immediately; avoids proxy timeouts.
			void reloadDockerResource(proxyName, input?.serverId).catch((err) => {
				console.error("reloadTraefik background:", err);
			});
			await audit(ctx, {
				action: "reload",
				resourceType: "settings",
				resourceName: proxyName,
			});
			return true;
		}),
	certificateConflicts: adminProcedure
		.input(apiServerSchema)
		.query(async ({ input, ctx }) => {
			await assertServerAccess(ctx.session, input?.serverId);
			return findShadowedLetsEncryptHosts(
				input?.serverId ?? null,
				ctx.session.activeOrganizationId,
			);
		}),
	fixCertificateConflicts: adminProcedure
		.input(
			z.object({
				serverId: z.string().optional(),
				hosts: z.array(z.string().min(1)).min(1),
			}),
		)
		.mutation(async ({ input, ctx }) => {
			await assertServerAccess(ctx.session, input.serverId);
			const removed = await removeShadowedLetsEncryptCertificates(
				input.serverId ?? null,
				ctx.session.activeOrganizationId,
				input.hosts,
			);
			if (removed.length > 0) {
				await audit(ctx, {
					action: "update",
					resourceType: "settings",
					resourceName: PROXY_CONTAINER_NAME,
				});
			}
			return removed;
		}),
	toggleDashboard: adminProcedure
		.input(apiEnableDashboard)
		.mutation(async ({ input, ctx }) => {
			await assertServerAccess(ctx.session, input?.serverId);
			const proxyName = await resolveActiveProxyContainerName(input.serverId);
			const ports = await readPorts(proxyName, input.serverId);
			// Preserve raw env entries verbatim without dotenv re-parsing (which strips values at "#").
			const env = await readEnvironmentVariableList(proxyName, input.serverId);
			let newPorts = [...ports];
			const hasDashboardPort = ports.some((port) => port.targetPort === 8080);
			if (input.enableDashboard) {
				if (!hasDashboardPort) {
					const portCheck = await checkPortInUse(8080, input.serverId);
					if (portCheck.isInUse) {
						const conflictInfo = portCheck.conflictingContainer
							? ` by ${portCheck.conflictingContainer}`
							: "";
						throw new TRPCError({
							code: "CONFLICT",
							message: `Port 8080 is already in use${conflictInfo}. Please stop the conflicting service or use a different port for the proxy dashboard.`,
						});
					}
					newPorts.push({
						targetPort: 8080,
						publishedPort: 8080,
						protocol: "tcp",
					});
				}
			} else {
				newPorts = ports.filter((port) => port.targetPort !== 8080);
			}

			// Synchronize `api.insecure` in traefik.yml so HAProxy actually opens/closes fe_dashboard on :8080
			// when port 8080 is toggled. Capture previous `api.insecure` value so rollback preserves any concurrent edits.
			const { MAIN_TRAEFIK_PATH } = paths(!!input.serverId);
			const mainConfigPath = path.join(MAIN_TRAEFIK_PATH, "traefik.yml");
			let prevApiInsecure: unknown;
			let hadPrevApiKey = false;
			let wroteMainConfig = false;
			try {
				const prevRawMain = input.serverId
					? await readConfigInPath(mainConfigPath, input.serverId)
					: readMainConfig();
				if (prevRawMain) {
					const parsed = (parse(prevRawMain) ?? {}) as Record<string, any>;
					const prevApi =
						typeof parsed.api === "object" && parsed.api !== null
							? parsed.api
							: undefined;
					hadPrevApiKey = Boolean(prevApi && "insecure" in prevApi);
					prevApiInsecure = prevApi?.insecure;
					parsed.api = {
						...(prevApi ?? {}),
						insecure: input.enableDashboard,
					};
					const updatedYaml = stringify(parsed);
					if (input.serverId) {
						await writeTraefikConfigInPath(
							mainConfigPath,
							updatedYaml,
							input.serverId,
						);
					} else {
						writeMainConfig(updatedYaml);
					}
					wroteMainConfig = true;
				}
			} catch (err) {
				console.error("toggleDashboard: failed to update api.insecure:", err);
				throw new TRPCError({
					code: "INTERNAL_SERVER_ERROR",
					message: `Failed to update ${getProxyLabel()} dashboard configuration: ${err instanceof Error ? err.message : String(err)}`,
					cause: err,
				});
			}

			// Run in background so the request returns immediately; client polls /api/health.
			// Avoids proxy timeouts (520) while the proxy is recreated.
			void writeTraefikSetup({
				env,
				additionalPorts: newPorts,
				serverId: input.serverId,
			}).catch(async (err) => {
				console.error("toggleDashboard background writeTraefikSetup:", err);
				if (wroteMainConfig) {
					try {
						const latestRaw = input.serverId
							? await readConfigInPath(mainConfigPath, input.serverId)
							: readMainConfig();
						if (latestRaw) {
							const latestParsed = (parse(latestRaw) ?? {}) as Record<string, any>;
							const apiObj =
								typeof latestParsed.api === "object" && latestParsed.api !== null
									? { ...latestParsed.api }
									: {};
							if (hadPrevApiKey) {
								apiObj.insecure = prevApiInsecure;
							} else {
								delete apiObj.insecure;
							}
							latestParsed.api = apiObj;
							const restoredYaml = stringify(latestParsed);
							if (input.serverId) {
								await writeTraefikConfigInPath(
									mainConfigPath,
									restoredYaml,
									input.serverId,
								);
							} else {
								writeMainConfig(restoredYaml);
							}
						}
					} catch (rollbackErr) {
						console.error(
							"toggleDashboard: failed to rollback api.insecure:",
							rollbackErr,
						);
					}
				}
			});
			await audit(ctx, {
				action: "update",
				resourceType: "settings",
				resourceName: "toggle-dashboard",
			});
			return true;
		}),
	cleanUnusedImages: adminProcedure
		.input(apiServerSchema)
		.mutation(async ({ input, ctx }) => {
			await assertServerAccess(ctx.session, input?.serverId);
			await cleanupImages(input?.serverId);
			await audit(ctx, {
				action: "delete",
				resourceType: "settings",
				resourceName: "clean-unused-images",
			});
			return true;
		}),
	cleanUnusedVolumes: adminProcedure
		.use(requireSensitiveVerification)
		.input(apiServerSchema)
		.mutation(async ({ input, ctx }) => {
			await assertServerAccess(ctx.session, input?.serverId);
			await cleanupVolumes(input?.serverId);
			await audit(ctx, {
				action: "delete",
				resourceType: "settings",
				resourceName: "clean-unused-volumes",
			});
			return true;
		}),
	cleanStoppedContainers: adminProcedure
		.input(apiServerSchema)
		.mutation(async ({ input, ctx }) => {
			await assertServerAccess(ctx.session, input?.serverId);
			await cleanupContainers(input?.serverId);
			await audit(ctx, {
				action: "delete",
				resourceType: "settings",
				resourceName: "clean-stopped-containers",
			});
			return true;
		}),
	cleanDockerBuilder: adminProcedure
		.input(apiServerSchema)
		.mutation(async ({ input, ctx }) => {
			await assertServerAccess(ctx.session, input?.serverId);
			await cleanupBuilders(input?.serverId);
			await audit(ctx, {
				action: "delete",
				resourceType: "settings",
				resourceName: "clean-docker-builder",
			});
		}),
	cleanDockerPrune: adminProcedure
		.use(requireSensitiveVerification)
		.input(apiServerSchema)
		.mutation(async ({ input, ctx }) => {
			await assertServerAccess(ctx.session, input?.serverId);
			await cleanupSystem(input?.serverId);
			await cleanupBuilders(input?.serverId);
			await audit(ctx, {
				action: "delete",
				resourceType: "settings",
				resourceName: "clean-docker-prune",
			});
			return true;
		}),
	cleanAll: adminProcedure
		.use(requireSensitiveVerification)
		.input(apiServerSchema)
		.mutation(async ({ input, ctx }) => {
			await assertServerAccess(ctx.session, input?.serverId);
			// Execute cleanup in background and return immediately to avoid gateway timeouts
			const result = await cleanupAllBackground(input?.serverId);
			await audit(ctx, {
				action: "delete",
				resourceType: "settings",
				resourceName: "clean-all",
			});
			return result;
		}),
	cleanMonitoring: adminProcedure.mutation(async ({ ctx }) => {
		if (IS_CLOUD) {
			return true;
		}
		const { MONITORING_PATH } = paths();
		await recreateDirectory(MONITORING_PATH);
		await audit(ctx, {
			action: "delete",
			resourceType: "settings",
			resourceName: "clean-monitoring",
		});
		return true;
	}),
	getDockerDiskUsage: withPermission("docker", "read").query(async () => {
		if (IS_CLOUD) {
			return [];
		}
		return getDockerDiskUsage();
	}),
	saveSSHPrivateKey: adminProcedure
		.use(requireSensitiveVerification)
		.input(apiSaveSSHKey)
		.mutation(async ({ input, ctx }) => {
			if (IS_CLOUD) {
				return true;
			}
			await updateWebServerSettings({
				sshPrivateKey: input.sshPrivateKey,
			});
			await audit(ctx, {
				action: "update",
				resourceType: "settings",
				resourceName: "ssh-private-key",
			});
			return true;
		}),
	assignDomainServer: adminProcedure
		.input(apiAssignDomain)
		.mutation(async ({ input, ctx }) => {
			if (IS_CLOUD) {
				return true;
			}
			const currentSettings = await getWebServerSettings();
			const hostChanged =
				input.host.trim().toLowerCase() !==
				(currentSettings?.host ?? "").trim().toLowerCase();
			// In Stealth Entry Gate (Ghost Mode), port 3000 is intentionally closed and the fixed
			// secret IP entry URL provides break-glass access, so changing the panel domain is safe.
			const stealthEntryActive = Boolean(
				process.env.DOKPLOY_ENTRY_PATH?.trim() ||
					process.env.DOKPLOY_ENTRY_PATH_FILE?.trim(),
			);
			if (
				hostChanged &&
				!stealthEntryActive &&
				!(await isPanelPortPublished())
			) {
				throw new TRPCError({
					code: "PRECONDITION_FAILED",
					message:
						"Port 3000 is disabled, enable it before changing or removing the panel domain",
				});
			}
			const settings = await updateWebServerSettings({
				host: input.host,
				letsEncryptEmail: input.letsEncryptEmail,
				certificateType: input.certificateType,
				https: input.https,
			});

			if (!settings) {
				throw new TRPCError({
					code: "NOT_FOUND",
					message: "Web server settings not found",
				});
			}

			updateServerTraefik(settings, input.host);
			if (input.letsEncryptEmail) {
				updateLetsEncryptEmail(input.letsEncryptEmail);
			}

			await audit(ctx, {
				action: "update",
				resourceType: "settings",
				resourceName: "assign-domain-server",
			});
			return {
				...settings,
				certificateConflicts: await findShadowedHostsSafely(null, {
					host: input.host,
				}),
			};
		}),
	cleanSSHPrivateKey: adminProcedure
		.use(requireSensitiveVerification)
		.mutation(async ({ ctx }) => {
			if (IS_CLOUD) {
				return true;
			}
			await updateWebServerSettings({
				sshPrivateKey: null,
			});
			await audit(ctx, {
				action: "delete",
				resourceType: "settings",
				resourceName: "ssh-private-key",
			});
			return true;
		}),
	updateDockerCleanup: adminProcedure
		.input(apiUpdateDockerCleanup)
		.mutation(async ({ input, ctx }) => {
			if (input.serverId) {
				await assertServerAccess(ctx.session, input.serverId);
				const existingServer = await findServerById(input.serverId);
				if (
					existingServer.organizationId !== ctx.session?.activeOrganizationId
				) {
					throw new TRPCError({
						code: "UNAUTHORIZED",
						message: "You are not authorized to access this server",
					});
				}

				await updateServerById(input.serverId, {
					enableDockerCleanup: input.enableDockerCleanup,
				});

				const server = await findServerById(input.serverId);

				if (server.enableDockerCleanup) {
					if (server.serverStatus === "inactive") {
						throw new TRPCError({
							code: "NOT_FOUND",
							message: "Server is inactive",
						});
					}
					if (IS_CLOUD) {
						await schedule({
							cronSchedule: CLEANUP_CRON_JOB,
							serverId: input.serverId,
							type: "server",
						});
					} else {
						scheduleJob(server.serverId, CLEANUP_CRON_JOB, async () => {
							console.log(
								`Docker Cleanup ${new Date().toLocaleString()}] Running...`,
							);

							await cleanupAll(server.serverId);

							await sendDockerCleanupNotifications(server.organizationId);
						});
					}
				} else {
					if (IS_CLOUD) {
						await removeJob({
							cronSchedule: CLEANUP_CRON_JOB,
							serverId: input.serverId,
							type: "server",
						});
					} else {
						const currentJob = scheduledJobs[server.serverId];
						currentJob?.cancel();
					}
				}
			} else if (!IS_CLOUD) {
				const settingsUpdated = await updateWebServerSettings({
					enableDockerCleanup: input.enableDockerCleanup,
				});

				if (settingsUpdated?.enableDockerCleanup) {
					scheduleJob("docker-cleanup", CLEANUP_CRON_JOB, async () => {
						console.log(
							`Docker Cleanup ${new Date().toLocaleString()}] Running...`,
						);

						await cleanupAll();

						await sendDockerCleanupNotifications(
							ctx.session.activeOrganizationId,
						);
					});
				} else {
					const currentJob = scheduledJobs["docker-cleanup"];
					currentJob?.cancel();
				}
			}

			await audit(ctx, {
				action: "update",
				resourceType: "settings",
				resourceName: "docker-cleanup",
			});
			return true;
		}),

	updateRemoteServersOnly: enterpriseProcedure
		.input(z.object({ remoteServersOnly: z.boolean() }))
		.mutation(async ({ input, ctx }) => {
			if (IS_CLOUD) {
				throw new TRPCError({
					code: "BAD_REQUEST",
					message: "This feature is only available for self-hosted instances",
				});
			}

			await updateWebServerSettings({
				remoteServersOnly: input.remoteServersOnly,
			});

			await audit(ctx, {
				action: "update",
				resourceType: "settings",
				resourceName: "remote-servers-only",
			});
			return true;
		}),

	updateBuildsConcurrency: adminProcedure
		.input(apiUpdateWebServerBuildsConcurrency)
		.mutation(async ({ input, ctx }) => {
			if (IS_CLOUD) {
				throw new TRPCError({
					code: "BAD_REQUEST",
					message: "This feature is only available for self-hosted instances",
				});
			}

			await updateWebServerSettings({
				buildsConcurrency: input.buildsConcurrency,
			});

			await audit(ctx, {
				action: "update",
				resourceType: "settings",
				resourceName: "builds-concurrency",
			});
			return true;
		}),

	updateEnforceSSO: enterpriseProcedure
		.use(requireSensitiveVerification)
		.input(z.object({ enforceSSO: z.boolean() }))
		.mutation(async ({ input, ctx }) => {
			if (IS_CLOUD) {
				throw new TRPCError({
					code: "BAD_REQUEST",
					message: "This feature is only available for self-hosted instances",
				});
			}

			await updateWebServerSettings({
				enforceSSO: input.enforceSSO,
			});

			await audit(ctx, {
				action: "update",
				resourceType: "settings",
				resourceName: "enforce-sso",
			});
			return true;
		}),

	readTraefikConfig: adminProcedure.query(() => {
		if (IS_CLOUD) {
			return true;
		}
		const traefikConfig = readMainConfig();
		return traefikConfig;
	}),

	updateTraefikConfig: adminProcedure
		.input(apiTraefikConfig)
		.mutation(async ({ input, ctx }) => {
			if (IS_CLOUD) {
				return true;
			}
			writeMainConfig(input.traefikConfig);
			await audit(ctx, {
				action: "update",
				resourceType: "settings",
				resourceName: "traefik-config",
			});
			return true;
		}),

	readWebServerTraefikConfig: adminProcedure.query(() => {
		if (IS_CLOUD) {
			return true;
		}
		const traefikConfig = readConfig("dokploy");
		return traefikConfig;
	}),
	updateWebServerTraefikConfig: adminProcedure
		.input(apiTraefikConfig)
		.mutation(async ({ input, ctx }) => {
			if (IS_CLOUD) {
				return true;
			}
			writeConfig("dokploy", input.traefikConfig);
			await audit(ctx, {
				action: "update",
				resourceType: "settings",
				resourceName: "web-server-traefik-config",
			});
			return true;
		}),

	readMiddlewareTraefikConfig: adminProcedure.query(() => {
		if (IS_CLOUD) {
			return true;
		}
		const traefikConfig = readConfig("middlewares");
		return traefikConfig;
	}),

	updateMiddlewareTraefikConfig: adminProcedure
		.input(apiTraefikConfig)
		.mutation(async ({ input, ctx }) => {
			if (IS_CLOUD) {
				return true;
			}
			writeConfig("middlewares", input.traefikConfig);
			await audit(ctx, {
				action: "update",
				resourceType: "settings",
				resourceName: "middleware-traefik-config",
			});
			return true;
		}),
	getUpdateData: protectedProcedure.mutation(async () => {
		if (IS_CLOUD) {
			return DEFAULT_UPDATE_DATA;
		}

		return await getUpdateData(packageInfo.version);
	}),
	updateServer: adminProcedure.mutation(async ({ ctx }) => {
		if (IS_CLOUD) {
			return true;
		}

		const resourceType = await getDockerResourceType("dokploy");
		if (resourceType !== "service") {
			throw new TRPCError({
				code: "BAD_REQUEST",
				message:
					"Dokploy is not running as a Docker service, so in-panel updates are unavailable here. Update manually instead.",
			});
		}

		const data = await getUpdateData(packageInfo.version);
		if (data.updateAvailable && data.latestVersion) {
			const imageRepo = stripImageTagOrDigest(
				process.env.DOKPLOY_IMAGE ||
					"ghcr.io/jawaddepp/dokploy-haproxy/panel",
			);
			void spawnAsync("docker", [
				"service",
				"update",
				"--detach",
				"--with-registry-auth",
				"--force",
				"--image",
				`${imageRepo}:${data.latestVersion}`,
				"dokploy",
			]).catch((error) => {
				console.error("Background Dokploy update failed:", error);
			});
			await audit(ctx, {
				action: "update",
				resourceType: "settings",
				resourceName: "dokploy-version",
			});
		}

		return true;
	}),

	getDokployVersion: protectedProcedure.query(() => {
		return packageInfo.version;
	}),
	getReleaseTag: protectedProcedure.query(() => {
		return getDokployImageTag();
	}),
	readDirectories: protectedProcedure
		.input(apiServerSchema)
		.query(async ({ ctx, input }) => {
			await assertServerAccess(ctx.session, input?.serverId);
			try {
				await checkPermission(ctx, { traefikFiles: ["read"] });
				if (input?.serverId) {
					const server = await findServerById(input.serverId);
					if (server.organizationId !== ctx.session?.activeOrganizationId) {
						throw new TRPCError({ code: "UNAUTHORIZED" });
					}
				}
				const { MAIN_TRAEFIK_PATH } = paths(!!input?.serverId);
				const result = await readDirectory(MAIN_TRAEFIK_PATH, input?.serverId);
				return result || [];
			} catch (error) {
				throw error;
			}
		}),

	updateTraefikFile: protectedProcedure
		.input(apiModifyTraefikConfig)
		.mutation(async ({ input, ctx }) => {
			await assertServerAccess(ctx.session, input?.serverId);
			await checkPermission(ctx, { traefikFiles: ["write"] });
			if (input.serverId) {
				const server = await findServerById(input.serverId);
				if (server.organizationId !== ctx.session?.activeOrganizationId) {
					throw new TRPCError({ code: "UNAUTHORIZED" });
				}
			}
			const safePath = resolveTraefikFilePath(input.path, input?.serverId);
			if (
				isSensitiveProxyKeyFile(safePath) &&
				ctx.user.role !== "owner" &&
				ctx.user.role !== "admin"
			) {
				throw new TRPCError({
					code: "FORBIDDEN",
					message: "Only owners and admins can modify TLS private key or ACME state files",
				});
			}
			await writeTraefikConfigInPath(
				safePath,
				input.traefikConfig,
				input?.serverId,
			);
			await audit(ctx, {
				action: "update",
				resourceType: "settings",
				resourceName: "traefik-file",
			});
			return true;
		}),

	readTraefikFile: protectedProcedure
		.input(apiReadTraefikConfig)
		.query(async ({ input, ctx }) => {
			await assertServerAccess(ctx.session, input?.serverId);
			await checkPermission(ctx, { traefikFiles: ["read"] });

			if (input.serverId) {
				const server = await findServerById(input.serverId);

				if (server.organizationId !== ctx.session?.activeOrganizationId) {
					throw new TRPCError({ code: "UNAUTHORIZED" });
				}
			}

			const safePath = resolveTraefikFilePath(input.path, input.serverId);
			if (
				isSensitiveProxyKeyFile(safePath) &&
				ctx.user.role !== "owner" &&
				ctx.user.role !== "admin"
			) {
				throw new TRPCError({
					code: "FORBIDDEN",
					message: "Only owners and admins can read TLS private key or ACME state files",
				});
			}
			return readConfigInPath(safePath, input.serverId);
		}),
	getIp: protectedProcedure.query(async () => {
		if (IS_CLOUD) {
			return "";
		}
		const settings = await getWebServerSettings();
		return settings?.serverIp || "";
	}),
	updateServerIp: adminProcedure
		.input(
			z.object({
				serverIp: z.string(),
			}),
		)
		.mutation(async ({ input, ctx }) => {
			if (IS_CLOUD) {
				return true;
			}
			const settings = await updateWebServerSettings({
				serverIp: input.serverIp,
			});
			await audit(ctx, {
				action: "update",
				resourceType: "settings",
				resourceName: "server-ip",
			});
			return settings;
		}),

	getOpenApiDocument: protectedProcedure.query(
		async ({ ctx }): Promise<unknown> => {
			const rawProto = ctx.req.headers["x-forwarded-proto"];
			const firstProto = (Array.isArray(rawProto) ? rawProto[0] : rawProto)
				?.split(",")[0]
				?.trim()
				.toLowerCase();
			const protocol = firstProto === "https" ? "https" : "http";
			const host = resolveSafeOpenApiHost(ctx.req.headers.host);
			const url = `${protocol}://${host}/api`;
			const { generateOpenApiDocument } = await import("@dokploy/trpc-openapi");
			const openApiDocument = generateOpenApiDocument(appRouter, {
				title: "tRPC OpenAPI",
				version: packageInfo.version,
				baseUrl: url,
				docsUrl: `${url}/settings.getOpenApiDocument`,
				tags: [
					"admin",
					"docker",
					"compose",
					"registry",
					"cluster",
					"user",
					"domain",
					"destination",
					"backup",
					"deployment",
					"mounts",
					"certificates",
					"settings",
					"security",
					"redirects",
					"port",
					"project",
					"application",
					"mysql",
					"postgres",
					"redis",
					"mongo",
					"libsql",
					"mariadb",
					"sshRouter",
					"gitProvider",
					"bitbucket",
					"ai",
					"github",
					"gitlab",
					"gitea",
					"tag",
					"patch",
					"server",
					"volumeBackups",
					"environment",
					"auditLog",
					"customRole",
					"whitelabeling",
					"sso",
					"licenseKey",
					"organization",
					"previewDeployment",
					"sandbox",
				],
			});

			openApiDocument.info = {
				title: "Dokploy API",
				description: "Endpoints for dokploy",
				version: packageInfo.version,
			};

			// Add security schemes configuration
			openApiDocument.components = {
				...openApiDocument.components,
				securitySchemes: {
					apiKey: {
						type: "apiKey",
						in: "header",
						name: "x-api-key",
						description: "API key authentication",
					},
				},
			};

			// Apply security globally to all endpoints
			openApiDocument.security = [
				{
					apiKey: [],
				},
			];
			return openApiDocument;
		},
	),
	readTraefikEnv: adminProcedure
		.input(apiServerSchema)
		.query(async ({ input, ctx }) => {
			await assertServerAccess(ctx.session, input?.serverId);
			const proxyName = await resolveActiveProxyContainerName(input?.serverId);
			const envVars = await readEnvironmentVariables(
				proxyName,
				input?.serverId,
			);
			return envVars;
		}),

	writeTraefikEnv: adminProcedure
		.input(z.object({ env: z.string(), serverId: z.string().optional() }))
		.mutation(async ({ input, ctx }) => {
			await assertServerAccess(ctx.session, input?.serverId);
			const envs = prepareEnvironmentVariables(input.env);
			const proxyName = await resolveActiveProxyContainerName(input?.serverId);
			const ports = await readPorts(proxyName, input?.serverId);

			// Run in background so the request returns immediately; client polls /api/health.
			void writeTraefikSetup({
				env: envs,
				additionalPorts: ports,
				serverId: input.serverId,
			}).catch((err) => {
				console.error("writeTraefikEnv background writeTraefikSetup:", err);
			});
			await audit(ctx, {
				action: "update",
				resourceType: "settings",
				resourceName: "traefik-env",
			});
			return true;
		}),
	getPanelPortStatus: adminProcedure.query(async ({ ctx }) => {
		if (IS_CLOUD) {
			return null;
		}
		const settings = await getWebServerSettings();
		return {
			enabled: await isPanelPortPublished(),
			panelHost: settings?.host ?? null,
			accessedViaPanelHost: isRequestFromPanelHost(
				ctx.req.headers.host,
				settings?.host,
			),
			recoveryCommand: PANEL_PORT_RECOVERY_COMMAND,
		};
	}),
	togglePanelPort: adminProcedure
		.input(z.object({ enable: z.boolean() }))
		.mutation(async ({ input, ctx }) => {
			if (IS_CLOUD) {
				throw new TRPCError({ code: "UNAUTHORIZED" });
			}
			if (!input.enable) {
				const settings = await getWebServerSettings();
				if (!settings?.host) {
					throw new TRPCError({
						code: "PRECONDITION_FAILED",
						message:
							"Configure a domain for the Dokploy panel before disabling port 3000",
					});
				}
				if (!isRequestFromPanelHost(ctx.req.headers.host, settings.host)) {
					throw new TRPCError({
						code: "PRECONDITION_FAILED",
						message: `Access the panel through ${settings.host} to disable port 3000`,
					});
				}
			}
			await togglePanelPort(input.enable);
			await audit(ctx, {
				action: "update",
				resourceType: "settings",
				resourceName: input.enable ? "enable-panel-port" : "disable-panel-port",
			});
			return true;
		}),
	haveTraefikDashboardPortEnabled: adminProcedure
		.input(apiServerSchema)
		.query(async ({ input, ctx }) => {
			await assertServerAccess(ctx.session, input?.serverId);
			const proxyName = await resolveActiveProxyContainerName(input?.serverId);
			const ports = await readPorts(proxyName, input?.serverId);
			return ports.some((port) => port.targetPort === 8080);
		}),

	readStatsLogs: adminProcedure
		.meta({
			openapi: {
				path: "/read-stats-logs",
				method: "POST",
				override: true,
				enabled: false,
			},
		})
		.input(apiReadStatsLogs)
		.query(async ({ input }) => {
			if (IS_CLOUD) {
				return {
					data: [],
					totalCount: 0,
				};
			}
			const rawConfig = await readMonitoringConfig(input.dateRange);

			const parsedConfig = parseRawConfig(
				rawConfig as string,
				input.page,
				input.sort,
				input.search,
				input.status,
				input.dateRange,
			);

			return parsedConfig;
		}),
	readStats: adminProcedure
		.meta({
			openapi: {
				path: "/read-stats",
				method: "POST",
				override: true,
				enabled: false,
			},
		})
		.input(
			z
				.object({
					dateRange: z
						.object({
							start: z.string().optional(),
							end: z.string().optional(),
						})
						.optional(),
				})
				.optional(),
		)
		.query(async ({ input }) => {
			if (IS_CLOUD) {
				return [];
			}
			const rawConfig = await readMonitoringConfig(input?.dateRange);
			const processedLogs = processLogs(rawConfig as string, input?.dateRange);
			return processedLogs || [];
		}),
	haveActivateRequests: protectedProcedure.query(async () => {
		if (IS_CLOUD) {
			return true;
		}
		const config = readMainConfig();

		if (!config) return false;
		const parsedConfig = parse(config) as {
			accessLog?: {
				filePath: string;
			};
		};

		return !!parsedConfig?.accessLog?.filePath;
	}),
	toggleRequests: adminProcedure
		.input(
			z.object({
				enable: z.boolean(),
			}),
		)
		.mutation(async ({ input, ctx }) => {
			if (IS_CLOUD) {
				return true;
			}
			const mainConfig = readMainConfig();
			if (!mainConfig) return false;

			const currentConfig = parse(mainConfig) as {
				accessLog?: {
					filePath: string;
				};
			};

			if (input.enable) {
				const config = {
					accessLog: {
						filePath: "/etc/dokploy/traefik/dynamic/access.log",
						format: "json",
						bufferingSize: 100,
					},
				};
				currentConfig.accessLog = config.accessLog;
			} else {
				currentConfig.accessLog = undefined;
			}

			writeMainConfig(stringify(currentConfig));
			await audit(ctx, {
				action: "update",
				resourceType: "settings",
				resourceName: "toggle-requests",
			});
			return true;
		}),
	isCloud: publicProcedure.query(async () => {
		return IS_CLOUD;
	}),
	isAdminPresent: publicProcedure.query(async () => {
		return await isAdminPresent();
	}),
	getPostHogConfig: publicProcedure.query(() => {
		const key = getPostHogKey();
		return key ? { key, host: POSTHOG_HOST } : null;
	}),
	isUserSubscribed: protectedProcedure.query(async ({ ctx }) => {
		const haveServers = await db.query.server.findMany({
			where: eq(server.organizationId, ctx.session?.activeOrganizationId || ""),
		});
		const haveProjects = await db.query.projects.findMany({
			where: eq(
				projects.organizationId,
				ctx.session?.activeOrganizationId || "",
			),
		});
		return haveServers.length > 0 || haveProjects.length > 0;
	}),
	health: publicProcedure.query(async () => {
		try {
			await db.execute(sql`SELECT 1`);
			return { status: "ok" };
		} catch (error) {
			console.error("Database connection error:", error);
			throw error;
		}
	}),
	checkInfrastructureHealth: adminProcedure.query(async () => {
		if (IS_CLOUD) {
			return {
				postgres: { status: "healthy" as const },
				traefik: { status: "healthy" as const },
			};
		}

		const [postgres, traefik] = await Promise.all([
			checkPostgresHealth(),
			checkTraefikHealth(),
		]);

		return { postgres, traefik };
	}),
	setupGPU: adminProcedure
		.input(
			z.object({
				serverId: z.string().optional(),
			}),
		)
		.mutation(async ({ input, ctx }) => {
			await assertServerAccess(ctx.session, input?.serverId);
			if (IS_CLOUD && !input.serverId) {
				throw new Error("Select a server to enable the GPU Setup");
			}

			try {
				await setupGPUSupport(input.serverId);
				await audit(ctx, {
					action: "update",
					resourceType: "settings",
					resourceName: "setup-gpu",
				});
				return { success: true };
			} catch (error) {
				console.error("GPU Setup Error:", error);
				throw error;
			}
		}),
	checkGPUStatus: adminProcedure
		.input(
			z.object({
				serverId: z.string().optional(),
			}),
		)
		.query(async ({ input, ctx }) => {
			await assertServerAccess(ctx.session, input?.serverId);
			if (IS_CLOUD && !input.serverId) {
				return {
					driverInstalled: false,
					driverVersion: undefined,
					gpuModel: undefined,
					runtimeInstalled: false,
					runtimeConfigured: false,
					cudaSupport: undefined,
					cudaVersion: undefined,
					memoryInfo: undefined,
					availableGPUs: 0,
					swarmEnabled: false,
					gpuResources: 0,
				};
			}

			try {
				return await checkGPUStatus(input.serverId || "");
			} catch (error) {
				const message =
					error instanceof Error ? error.message : "Failed to check GPU status";
				throw new TRPCError({
					code: "BAD_REQUEST",
					message,
				});
			}
		}),
	updateTraefikPorts: adminProcedure
		.input(
			z.object({
				serverId: z.string().optional(),
				additionalPorts: z.array(
					z.object({
						targetPort: z.number().int().min(1).max(65535),
						publishedPort: z.number().int().min(1).max(65535),
						protocol: z.enum(["tcp", "udp", "sctp"]),
					}),
				),
			}),
		)
		.mutation(async ({ input, ctx }) => {
			await assertServerAccess(ctx.session, input?.serverId);
			try {
				if (IS_CLOUD && !input.serverId) {
					throw new TRPCError({
						code: "UNAUTHORIZED",
						message: `Please set a serverId to update ${getProxyLabel()} ports`,
					});
				}
				const proxyName = await resolveActiveProxyContainerName(
					input?.serverId,
				);
				const env = await readEnvironmentVariableList(
					proxyName,
					input?.serverId,
				);
				const currentPorts = await readPorts(proxyName, input?.serverId).catch(
					() => [],
				);
				const ownedPublishedPorts = new Set(
					currentPorts.map((p) => p.publishedPort),
				);

				const seenPublished = new Set<string>();
				for (const port of input.additionalPorts) {
					const proto = port.protocol ?? "tcp";
					if (
						(port.publishedPort === 80 && proto === "tcp") ||
						(port.publishedPort === 443 && (proto === "tcp" || proto === "udp")) ||
						(port.targetPort === 80 && proto === "tcp") ||
						(port.targetPort === 443 && (proto === "tcp" || proto === "udp"))
					) {
						throw new TRPCError({
							code: "BAD_REQUEST",
							message: `Port ${port.publishedPort}/${proto} is reserved for standard HTTP/HTTPS traffic`,
						});
					}
					const key = `${port.publishedPort}/${proto}`;
					if (seenPublished.has(key)) {
						throw new TRPCError({
							code: "BAD_REQUEST",
							message: `Duplicate published port mapping ${key}`,
						});
					}
					seenPublished.add(key);
				}

				for (const port of input.additionalPorts) {
					if (ownedPublishedPorts.has(port.publishedPort)) {
						continue;
					}
					const portCheck = await checkPortInUse(
						port.publishedPort,
						input.serverId,
					);
					if (portCheck.isInUse) {
						throw new TRPCError({
							code: "CONFLICT",
							message: `Port ${port.publishedPort} is already in use by ${portCheck.conflictingContainer}`,
						});
					}
				}

				// Run in background so the request returns immediately; client polls /api/health.
				void writeTraefikSetup({
					env,
					additionalPorts: input.additionalPorts,
					serverId: input.serverId,
				}).catch((err) => {
					console.error(
						"updateTraefikPorts background writeTraefikSetup:",
						err,
					);
				});
				await audit(ctx, {
					action: "update",
					resourceType: "settings",
					resourceName: "traefik-ports",
				});
				return true;
			} catch (error) {
				if (error instanceof TRPCError) {
					throw error;
				}
				throw new TRPCError({
					code: "BAD_REQUEST",
					message:
						error instanceof Error
							? error.message
							: `Error updating ${getProxyLabel()} ports`,
					cause: error,
				});
			}
		}),
	getTraefikPorts: adminProcedure
		.input(apiServerSchema)
		.query(async ({ input, ctx }) => {
			await assertServerAccess(ctx.session, input?.serverId);
			const proxyName = await resolveActiveProxyContainerName(input?.serverId);
			const ports = await readPorts(proxyName, input?.serverId);
			return ports;
		}),
	getTraefikOverview: adminProcedure
		.input(apiServerSchema)
		.query(async ({ input, ctx }) => {
			await assertServerAccess(ctx.session, input?.serverId);
			const key = input?.serverId ?? "local";
			const overview = await getTraefikOverview(input?.serverId);
			return {
				...overview,
				isUpdating: traefikUpdateLocks.has(key),
				lastUpdateError: traefikUpdateErrors.get(key) ?? null,
			};
		}),
	updateTraefik: adminProcedure
		.input(apiServerSchema)
		.mutation(async ({ input, ctx }) => {
			const serverId = input?.serverId;
			await assertServerAccess(ctx.session, serverId);

			const proxyLabel = getProxyLabel();
			const lockKey = serverId ?? "local";
			if (traefikUpdateLocks.has(lockKey)) {
				throw new TRPCError({
					code: "CONFLICT",
					message: `A ${proxyLabel} update is already running on this server`,
				});
			}
			const lock = Symbol(lockKey);
			traefikUpdateLocks.set(lockKey, lock);
			traefikUpdateErrors.delete(lockKey);
			// The lock can expire mid-update; never touch a newer update's lock.
			const ownsKey = () => {
				const holder = traefikUpdateLocks.get(lockKey);
				return holder === undefined || holder === lock;
			};
			const release = () => {
				if (traefikUpdateLocks.get(lockKey) === lock) {
					traefikUpdateLocks.delete(lockKey);
				}
			};

			let recreate: Promise<void>;
			try {
				const overview = await getTraefikOverview(serverId);
				if (overview.versionStatus !== "outdated") {
					throw new TRPCError({
						code: "BAD_REQUEST",
						message: `${proxyLabel} is not older than the recommended version v${overview.recommendedVersion}`,
					});
				}
				// A stopped container reports no published ports, so they would be lost.
				if (overview.state !== "running") {
					throw new TRPCError({
						code: "BAD_REQUEST",
						message: `${proxyLabel} is not running. Start it with Reload, then update it.`,
					});
				}
				// Not re-parsed as dotenv, which would cut values at "#".
				const proxyName = await resolveActiveProxyContainerName(serverId);
				const env = await readEnvironmentVariableList(proxyName, serverId);
				const ports = await readPorts(proxyName, serverId);

				try {
					await pullTraefikImage(serverId);
				} catch (error) {
					throw new TRPCError({
						code: "BAD_REQUEST",
						message: `Failed to pull ${proxyLabel} v${overview.recommendedVersion}: ${error instanceof Error ? error.message : error}`,
						cause: error,
					});
				}

				recreate = writeTraefikSetup({
					env,
					additionalPorts: ports,
					serverId,
				});
			} catch (error) {
				release();
				throw error;
			}

			// Expires in case a Docker call hangs.
			const lockTimer = setTimeout(release, 5 * 60_000);
			void recreate
				.catch((err) => {
					if (ownsKey()) {
						traefikUpdateErrors.set(
							lockKey,
							err instanceof Error ? err.message : String(err),
						);
					}
					console.error("updateTraefik background recreate:", err);
				})
				.finally(() => {
					clearTimeout(lockTimer);
					release();
				});
			await audit(ctx, {
				action: "update",
				resourceType: "settings",
				resourceName: "traefik-version",
			});
			return true;
		}),
	updateLogCleanup: adminProcedure
		.input(
			z.object({
				cronExpression: z.string().nullable(),
			}),
		)
		.mutation(async ({ input, ctx }) => {
			if (IS_CLOUD) {
				return true;
			}
			let result: boolean;
			if (input.cronExpression) {
				result = await startLogCleanup(input.cronExpression);
			} else {
				result = await stopLogCleanup();
			}
			await audit(ctx, {
				action: "update",
				resourceType: "settings",
				resourceName: "log-cleanup",
			});
			return result;
		}),

	getLogCleanupStatus: protectedProcedure.query(async () => {
		return getLogCleanupStatus();
	}),

	getDokployCloudIps: adminProcedure.query(async () => {
		if (!IS_CLOUD) {
			return [];
		}
		const ips = process.env.DOKPLOY_CLOUD_IPS?.split(",");
		return ips;
	}),

	getHaproxyStatus: adminProcedure
		.input(apiServerSchema)
		.query(async ({ input, ctx }) => {
			await assertServerAccess(ctx.session, input?.serverId);
			return getHaproxyRuntimeStatus(input?.serverId);
		}),

	readGeneratedHaproxyConfig: adminProcedure
		.input(apiServerSchema)
		.query(async ({ input, ctx }) => {
			await assertServerAccess(ctx.session, input?.serverId);
			return readGeneratedHaproxyConfig(input?.serverId);
		}),

	readHaproxyTuning: adminProcedure
		.input(apiServerSchema)
		.query(async ({ input, ctx }) => {
			await assertServerAccess(ctx.session, input?.serverId);
			return readHaproxyTuning(input?.serverId);
		}),

	updateHaproxyTuning: adminProcedure
		.input(
			z.object({
				serverId: z.string().optional(),
				tuning: haproxyTuningSchema,
			}),
		)
		.mutation(async ({ input, ctx }) => {
			await assertServerAccess(ctx.session, input.serverId);
			const saved = await writeHaproxyTuning(input.tuning, input.serverId);
			await audit(ctx, {
				action: "update",
				resourceType: "settings",
				resourceName: PROXY_CONTAINER_NAME,
			});
			return saved;
		}),
});
