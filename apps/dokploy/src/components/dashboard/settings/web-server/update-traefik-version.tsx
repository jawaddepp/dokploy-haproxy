import {
	AlertCircle,
	AlertTriangle,
	CheckCircle2,
	Info,
	Loader2,
	RefreshCcw,
} from "lucide-react";
import { useCallback, useEffect, useRef, useState } from "react";
import { toast } from "sonner";
import { AlertBlock } from "~/components/shared/alert-block";
import { Button } from "~/components/ui/button";
import {
	Dialog,
	DialogContent,
	DialogDescription,
	DialogFooter,
	DialogHeader,
	DialogTitle,
	DialogTrigger,
} from "~/components/ui/dialog";
import { api } from "~/utils/api";

interface Props {
	children?: React.ReactNode;
	serverId?: string;
}

const formatVersion = (v?: string | null) => {
	if (!v) return "";
	return /^\d/.test(v) ? `v${v}` : v;
};

export const UpdateTraefikVersion = ({ children, serverId }: Props) => {
	const [isOpen, setIsOpen] = useState(false);
	const [isWaiting, setIsWaiting] = useState(false);
	const mountedRef = useRef(true);
	const openRef = useRef(false);
	const timerRef = useRef<ReturnType<typeof setTimeout> | null>(null);
	const timerResolveRef = useRef<(() => void) | null>(null);
	const utils = api.useUtils();

	const cancelWaitTimer = useCallback(() => {
		if (timerRef.current !== null) {
			clearTimeout(timerRef.current);
			timerRef.current = null;
		}
		if (timerResolveRef.current !== null) {
			const resolve = timerResolveRef.current;
			timerResolveRef.current = null;
			resolve();
		}
	}, []);

	const waitCancellable = useCallback(
		(ms: number) =>
			new Promise<void>((resolve) => {
				cancelWaitTimer();
				if (!mountedRef.current || !openRef.current) {
					resolve();
					return;
				}
				timerResolveRef.current = resolve;
				timerRef.current = setTimeout(() => {
					timerRef.current = null;
					timerResolveRef.current = null;
					resolve();
				}, ms);
			}),
		[cancelWaitTimer],
	);

	useEffect(() => {
		mountedRef.current = true;
		return () => {
			mountedRef.current = false;
			openRef.current = false;
			cancelWaitTimer();
		};
	}, [cancelWaitTimer]);

	const handleOpenChange = (open: boolean) => {
		openRef.current = open;
		setIsOpen(open);
		if (!open) {
			cancelWaitTimer();
			setIsWaiting(false);
		}
	};

	const { data, isPending, isFetching, refetch, error, isError } =
		api.settings.getTraefikOverview.useQuery(
			{ serverId },
			{
				enabled: isOpen,
				retry: false,
				refetchInterval: (query) =>
					query.state.data?.isUpdating ? 3000 : false,
			},
		);

	const { mutateAsync: updateTraefik, isPending: isUpdating } =
		api.settings.updateTraefik.useMutation();

	const isInProgress = isUpdating || isWaiting || !!data?.isUpdating;
	const proxyLabel = data?.engine === "traefik" ? "Traefik" : "HAProxy";
	const recommendedLabel =
		data?.recommendedEngine === "traefik" ? "Traefik" : "HAProxy";
	const recommendedContainer =
		data?.recommendedEngine === "traefik"
			? "dokploy-traefik"
			: "dokploy-haproxy";

	// /api/health can't see a remote server's proxy, so poll its overview.
	const waitForTraefik = async (): Promise<
		{ ok: true } | { ok: false; error: string | null; cancelled?: boolean }
	> => {
		const deadline = Date.now() + 90_000;
		let confirmedStart: string | null = null;
		await waitCancellable(8000);
		while (Date.now() < deadline) {
			if (!mountedRef.current || !openRef.current) {
				return { ok: false, error: null, cancelled: true };
			}
			try {
				const overview = await utils.client.settings.getTraefikOverview.query({
					serverId,
				});
				if (!mountedRef.current || !openRef.current) {
					return { ok: false, error: null, cancelled: true };
				}
				if (!overview.isUpdating && overview.lastUpdateError) {
					return { ok: false, error: overview.lastUpdateError };
				}
				const isUp =
					!overview.isUpdating &&
					overview.state === "running" &&
					overview.versionStatus === "up-to-date" &&
					!!overview.startedAt;
				// A crash-looping container is briefly running; require the same start twice.
				if (isUp && overview.startedAt === confirmedStart) {
					return { ok: true };
				}
				confirmedStart = isUp ? overview.startedAt : null;
			} catch {
				// Expected while the UI is served through the proxy being replaced.
			}
			await waitCancellable(3000);
		}
		return { ok: false, error: null };
	};

	const handleUpdate = async () => {
		try {
			await updateTraefik({ serverId });
			if (!mountedRef.current || !openRef.current) return;
			setIsWaiting(true);
			const result = await waitForTraefik();
			if ("cancelled" in result && result.cancelled) return;
			if (result.ok) {
				toast.success(`${recommendedLabel} updated`);
			} else if (result.error) {
				toast.error(`${recommendedLabel} update failed: ${result.error}`);
			} else {
				toast.error(
					`${recommendedLabel} isn't running ${formatVersion(data?.recommendedVersion)} yet. Check View Logs for errors.`,
				);
			}
		} catch (error) {
			if (!mountedRef.current) return;
			const errorMessage =
				(error as Error)?.message ||
				`Failed to update ${recommendedLabel}. Please try again.`;
			toast.error(errorMessage);
		} finally {
			if (mountedRef.current) {
				setIsWaiting(false);
				refetch();
			}
		}
	};

	return (
		<Dialog open={isOpen} onOpenChange={handleOpenChange}>
			<DialogTrigger asChild>{children}</DialogTrigger>
			<DialogContent className="sm:max-w-md">
				<DialogHeader>
					<DialogTitle>{recommendedLabel} Proxy Update</DialogTitle>
					<DialogDescription>
						Compare the running reverse proxy with the {recommendedLabel}{" "}
						version recommended by this Dokploy release.
					</DialogDescription>
				</DialogHeader>

				{isError && !isInProgress && (
					<AlertBlock type="error" icon={<AlertTriangle className="size-4" />}>
						{error?.message}
					</AlertBlock>
				)}

				{isPending && !isError ? (
					<div className="flex items-center justify-center text-muted-foreground py-4">
						<Loader2 className="mr-2 h-4 w-4 animate-spin" />
						<span>Checking proxy version</span>
					</div>
				) : (
					data &&
					(!isError || isInProgress) && (
						<div className="space-y-4">
							{data.versionStatus !== "not-found" && (
								<div className="grid grid-cols-[auto_1fr] gap-x-6 gap-y-2 rounded-lg border p-4 text-sm">
									<span className="text-muted-foreground">
										Installed version
									</span>
									<span className="justify-self-end text-right font-medium break-all">
										{data.currentVersion && data.versionStatus !== "custom"
											? formatVersion(data.currentVersion)
											: data.image}
									</span>
									<span className="text-muted-foreground">
										Recommended version
									</span>
									<span className="justify-self-end font-medium">
										{formatVersion(data.recommendedVersion)}
									</span>
								</div>
							)}

							{data.lastUpdateError && !isInProgress && (
								<AlertBlock
									type="error"
									icon={<AlertTriangle className="size-4" />}
								>
									Last update failed: {data.lastUpdateError}
								</AlertBlock>
							)}
							{data.versionStatus !== "not-found" &&
								data.state !== "running" && (
									<AlertBlock
										type="error"
										icon={<AlertTriangle className="size-4" />}
									>
										{data.state === "restarting"
											? `${proxyLabel} keeps restarting, so your applications are unreachable. Check View Logs for the error.`
											: `${proxyLabel} is not running (${data.state ?? "unknown"}), so your applications are unreachable. Use Reload to start it${data.versionStatus === "outdated" ? ", then update it" : ""}.`}
									</AlertBlock>
								)}
							{data.versionStatus === "outdated" && (
								<AlertBlock
									type="warning"
									icon={<AlertCircle className="size-4" />}
								>
									Dokploy recommends {recommendedLabel}{" "}
									{formatVersion(data.recommendedVersion)}. Updating is optional
									and recreates
									the proxy container, so your applications may be unreachable
									for a few seconds. Env variables and port mappings are kept.
								</AlertBlock>
							)}
							{data.versionStatus === "up-to-date" &&
								data.state === "running" && (
									<AlertBlock
										type="success"
										icon={<CheckCircle2 className="size-4" />}
									>
										{proxyLabel} is on the version recommended by Dokploy.
									</AlertBlock>
								)}
							{data.versionStatus === "newer" && (
								<AlertBlock type="info" icon={<Info className="size-4" />}>
									{proxyLabel} is newer than the version recommended by Dokploy.
									No update needed.
								</AlertBlock>
							)}
							{data.versionStatus === "custom" && (
								<AlertBlock type="info" icon={<Info className="size-4" />}>
									{proxyLabel} runs a custom image, so Dokploy won't update it.
									Saving proxy env or port mappings replaces it with the
									official image.
								</AlertBlock>
							)}
							{data.versionStatus === "unknown" && (
								<AlertBlock
									type="warning"
									icon={<AlertCircle className="size-4" />}
								>
									Couldn't read a version from the proxy image{" "}
									<span className="font-mono">{data.image}</span>.
								</AlertBlock>
							)}
							{data.versionStatus === "not-found" && (
								<AlertBlock
									type="error"
									icon={<AlertTriangle className="size-4" />}
								>
									The {recommendedContainer} container was not found on this
									server.
								</AlertBlock>
							)}
						</div>
					)
				)}

				<DialogFooter>
					<Button
						variant="outline"
						onClick={() => refetch()}
						isLoading={isFetching && !isPending && !isInProgress}
						disabled={isInProgress}
					>
						<RefreshCcw className="h-4 w-4" />
						Check again
					</Button>
					<Button
						onClick={handleUpdate}
						isLoading={isInProgress}
						disabled={
							data?.versionStatus !== "outdated" ||
							data.state !== "running" ||
							isError ||
							isFetching
						}
					>
						{data?.versionStatus === "outdated"
							? `Update to ${formatVersion(data.recommendedVersion)}`
							: "Update"}
					</Button>
				</DialogFooter>
			</DialogContent>
		</Dialog>
	);
};
