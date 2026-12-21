import {
	haproxyCoreTuningSchema,
	haproxyLimitsSchema,
	haproxyTimeoutSchema,
	trustedProxySchema,
} from "@dokploy/server/utils/traefik/haproxy-limits";
import copy from "copy-to-clipboard";
import {
	Activity,
	AlertTriangle,
	CheckCircle2,
	Cloud,
	Copy,
	FileCode2,
	Gauge,
	Loader2,
	RefreshCcw,
	ShieldCheck,
} from "lucide-react";
import { useEffect, useRef, useState } from "react";
import { Controller, useForm } from "react-hook-form";
import { toast } from "sonner";
import { AlertBlock } from "~/components/shared/alert-block";
import { CodeEditor } from "~/components/shared/code-editor";
import { Badge } from "~/components/ui/badge";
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
import { Input } from "~/components/ui/input";
import { Label } from "~/components/ui/label";
import {
	Select,
	SelectContent,
	SelectItem,
	SelectTrigger,
	SelectValue,
} from "~/components/ui/select";
import { Switch } from "~/components/ui/switch";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "~/components/ui/tabs";
import { Textarea } from "~/components/ui/textarea";
import { api } from "~/utils/api";

interface Props {
	children?: React.ReactNode;
	serverId?: string;
}

const limitFields = [
	["maxServerConn", "Connections per backend server"],
	["floodTableSize", "IP table capacity"],
	["maxConnPerIP", "Open connections per IP"],
	["connRatePerIP", "New connections per 10 seconds"],
	["httpReqRatePerIP", "HTTP requests per 10 seconds"],
	["httpErrRatePerIP", "HTTP errors per 10 seconds"],
] as const;

const splitProxies = (value: string) =>
	value
		.split(/[\n,]/)
		.map((peer) => peer.trim())
		.filter(Boolean);

const defaultFormValues = {
	...haproxyCoreTuningSchema.parse({}),
	trustedProxies: "",
};

type TuningFormValues = typeof defaultFormValues;

export const HaproxyTuningModal = ({ children, serverId }: Props) => {
	const [isOpen, setIsOpen] = useState(false);
	const [activeTab, setActiveTab] = useState("status");
	// Track which server's tuning config has been hydrated into the form for the current open cycle.
	const currentKey = serverId ?? "local";
	const [hydratedKey, setHydratedKey] = useState<string | null>(null);
	const [isRefreshingAfterSave, setIsRefreshingAfterSave] = useState(false);
	const isHydrated = hydratedKey === currentKey;
	const hydratedDataRef = useRef<unknown>(null);
	const mountedRef = useRef(true);
	const isOpenRef = useRef(isOpen);
	const currentKeyRef = useRef(currentKey);
	const activeTabRef = useRef(activeTab);
	const saveTimerRef = useRef<ReturnType<typeof setTimeout> | null>(null);
	const saveResolveRef = useRef<(() => void) | null>(null);
	const utils = api.useUtils();

	isOpenRef.current = isOpen;
	currentKeyRef.current = currentKey;
	activeTabRef.current = activeTab;

	const clearSaveTimer = () => {
		if (saveTimerRef.current !== null) {
			clearTimeout(saveTimerRef.current);
			saveTimerRef.current = null;
		}
		if (saveResolveRef.current !== null) {
			const resolve = saveResolveRef.current;
			saveResolveRef.current = null;
			resolve();
		}
	};

	useEffect(() => {
		mountedRef.current = true;
		return () => {
			mountedRef.current = false;
			clearSaveTimer();
		};
	}, []);

	const {
		data: status,
		isPending: statusPending,
		isError: statusIsError,
		error: statusError,
		refetch: refetchStatus,
	} = api.settings.getHaproxyStatus.useQuery(
		{ serverId },
		{ enabled: isOpen, refetchInterval: isOpen ? 5000 : false },
	);

	const {
		data: tuning,
		refetch: refetchTuning,
		isError: tuningError,
		error: tuningLoadError,
		isFetching: tuningFetching,
	} = api.settings.readHaproxyTuning.useQuery(
		{ serverId },
		{
			enabled: isOpen,
			staleTime: 0,
			gcTime: 0,
			retry: false,
			refetchOnWindowFocus: false,
			refetchOnReconnect: false,
		},
	);

	const {
		data: generatedConfig,
		isPending: configPending,
		isFetching: configFetching,
		isError: configIsError,
		error: configError,
		refetch: refetchConfig,
	} = api.settings.readGeneratedHaproxyConfig.useQuery(
		{ serverId },
		{ enabled: isOpen && activeTab === "config" },
	);

	const { mutateAsync: saveTuning, isPending: isSaving } =
		api.settings.updateHaproxyTuning.useMutation();

	const {
		register,
		control,
		handleSubmit,
		getValues,
		setValue,
		resetField,
		reset,
		watch,
		formState: { errors, isDirty },
	} = useForm<TuningFormValues>({
		mode: "onBlur",
		defaultValues: defaultFormValues,
	});
	const protectionEnabled = watch("enableFloodProtection");
	const cloudflareEnabled = watch("cloudflareMode");

	useEffect(() => {
		if (!isOpen) {
			clearSaveTimer();
			hydratedDataRef.current = null;
			setHydratedKey(null);
			return;
		}
		if (!tuning || tuningFetching || tuningError) return;
		// Skip redundant resets when this exact server + data snapshot was already hydrated
		// (prevents mid-typing resets if isDirty toggles through the initial value).
		if (hydratedKey === currentKey && hydratedDataRef.current === tuning) return;
		if (hydratedKey === currentKey && isDirty) return;
		const parsed = haproxyCoreTuningSchema.parse(tuning);
		reset({ ...parsed, trustedProxies: parsed.trustedProxies.join("\n") });
		hydratedDataRef.current = tuning;
		setHydratedKey(currentKey);
	}, [
		isOpen,
		currentKey,
		hydratedKey,
		tuning,
		tuningFetching,
		tuningError,
		isDirty,
		reset,
	]);

	// A disabled field cannot receive focus. Keep valid unsaved edits, but
	// restore invalid entries to their last saved value before disabling.
	const restoreInvalidLimits = () => {
		const values = getValues();
		for (const [key] of limitFields) {
			if (
				key !== "maxServerConn" &&
				!haproxyLimitsSchema.shape[key].safeParse(values[key]).success
			) {
				resetField(key);
			}
		}
		if (
			!haproxyLimitsSchema.shape.trustedProxies.safeParse(
				splitProxies(values.trustedProxies),
			).success
		) {
			resetField("trustedProxies");
		}
	};

	const handleSave = handleSubmit(async ({ trustedProxies, ...values }) => {
		if (!tuning || tuningFetching || tuningError || !isHydrated) return;
		const saveKey = currentKey;
		const saveServerId = serverId;
		setIsRefreshingAfterSave(true);
		try {
			const saved = await saveTuning({
				serverId: saveServerId,
				tuning: {
					...tuning,
					...values,
					trustedProxies: splitProxies(trustedProxies),
				},
			});
			utils.settings.readHaproxyTuning.setData({ serverId: saveServerId }, saved);
			// Invalidate generated config so it refreshes lazily when the Config tab is opened.
			void utils.settings.readGeneratedHaproxyConfig.invalidate({
				serverId: saveServerId,
			});
			if (
				!mountedRef.current ||
				!isOpenRef.current ||
				currentKeyRef.current !== saveKey
			) {
				return;
			}
			const parsed = haproxyCoreTuningSchema.parse(saved);
			reset({ ...parsed, trustedProxies: parsed.trustedProxies.join("\n") });
			hydratedDataRef.current = saved;
			setHydratedKey(saveKey);
			toast.success(
				"HAProxy tuning saved. The controller will validate it before applying.",
			);
			try {
				await refetchTuning();
				// Wait past the controller's 250ms debounce so live status (& config if open) reflect the reload.
				await new Promise<void>((resolve) => {
					clearSaveTimer();
					saveResolveRef.current = resolve;
					saveTimerRef.current = setTimeout(() => {
						saveTimerRef.current = null;
						saveResolveRef.current = null;
						resolve();
					}, 600);
				});
				if (
					!mountedRef.current ||
					!isOpenRef.current ||
					currentKeyRef.current !== saveKey
				) {
					return;
				}
				const tasks: Promise<unknown>[] = [refetchStatus()];
				if (activeTabRef.current === "config") {
					tasks.push(refetchConfig());
				}
				await Promise.allSettled(tasks);
			} catch {
				// Tuning was already persisted; ignore transient post-save refresh failures.
			}
		} catch (error) {
			if (mountedRef.current) {
				toast.error(
					error instanceof Error
						? error.message
						: "Failed to save HAProxy tuning",
				);
			}
		} finally {
			if (mountedRef.current) {
				setIsRefreshingAfterSave(false);
			}
		}
	});

	const tuningErrorMessage = tuningLoadError?.message?.includes(
		"Invalid haproxy-tuning.yml",
	)
		? "Invalid haproxy-tuning.yml on this server. Correct the file before editing it here."
		: "Unable to load HAProxy tuning from this server. Verify connectivity and permissions, then retry.";

	return (
		<Dialog open={isOpen} onOpenChange={setIsOpen}>
			<DialogTrigger asChild>{children}</DialogTrigger>
			<DialogContent className="sm:max-w-4xl max-h-[88vh] overflow-y-auto">
				<DialogHeader>
					<DialogTitle className="flex flex-wrap items-center gap-2 pr-5">
						<Gauge aria-hidden="true" className="size-5 shrink-0" />
						<span className="hidden sm:inline">
							HAProxy Engine &amp; Tuning
						</span>
						<span className="sm:hidden">HAProxy</span>
						{status?.haproxy?.running && (
							<Badge variant="green" className="sm:ml-2">
								v{status.haproxy.version} Active
							</Badge>
						)}
						{status?.cloudflare?.enabled && (
							<Badge variant="blue" className="gap-1">
								<Cloud aria-hidden="true" className="size-3" />
								Cloudflare
								{status.cloudflare.originLock ? " (Origin Lock)" : ""}
							</Badge>
						)}
					</DialogTitle>
					<DialogDescription>
						Check live status, set traffic limits and review the generated
						configuration.
					</DialogDescription>
				</DialogHeader>

				<Tabs value={activeTab} onValueChange={setActiveTab} className="w-full">
					<TabsList className="grid w-full grid-cols-3">
						<TabsTrigger value="status" className="gap-1.5">
							<Activity aria-hidden="true" className="hidden sm:block" />
							<span className="hidden sm:inline">Live Status</span>
							<span className="sm:hidden">Status</span>
						</TabsTrigger>
						<TabsTrigger value="tuning" className="gap-1.5">
							<ShieldCheck aria-hidden="true" className="hidden sm:block" />
							<span className="hidden sm:inline">Performance &amp; TLS</span>
							<span className="sm:hidden">Tuning</span>
						</TabsTrigger>
						<TabsTrigger value="config" className="gap-1.5">
							<FileCode2 aria-hidden="true" className="hidden sm:block" />
							<span className="hidden sm:inline">Generated haproxy.cfg</span>
							<span className="sm:hidden">Config</span>
						</TabsTrigger>
					</TabsList>

					<TabsContent value="status" className="space-y-4 pt-4">
						{statusPending ? (
							<div className="flex items-center justify-center py-8 text-muted-foreground">
								<Loader2 className="mr-2 size-4 animate-spin" />
								Loading HAProxy telemetry...
							</div>
						) : statusIsError ? (
							<AlertBlock
								type="error"
								icon={<AlertTriangle className="size-4" />}
							>
								Failed to read HAProxy status:{" "}
								{statusError?.message || "Unknown error"}
							</AlertBlock>
						) : !status ? (
							<AlertBlock
								type="warning"
								icon={<AlertTriangle className="size-4" />}
							>
								HAProxy runtime API is unreachable. Ensure the{" "}
								<code>dokploy-haproxy</code> container is running on this
								server.
							</AlertBlock>
						) : (
							<>
								{status.haproxy.lastError ? (
									<AlertBlock
										type="error"
										icon={<AlertTriangle className="size-4" />}
									>
										Last config validation error (previous good config kept
										running): {status.haproxy.lastError}
									</AlertBlock>
								) : (
									<AlertBlock
										type="success"
										icon={<CheckCircle2 className="size-4" />}
									>
										HAProxy {status.haproxy.version} running smoothly (PID{" "}
										{status.haproxy.pid}, {status.haproxy.reloadCount} hitless
										reload{status.haproxy.reloadCount === 1 ? "" : "s"}).
									</AlertBlock>
								)}

								<div className="grid grid-cols-2 sm:grid-cols-4 gap-3">
									<StatBox label="HTTP Routers" value={status.routers} />
									<StatBox label="Backends" value={status.services} />
									<StatBox label="Middlewares" value={status.middlewares} />
									<StatBox
										label="TLS Certs"
										value={status.certificates.total}
									/>
									<StatBox
										label="Active Conns"
										value={status.haproxy.info?.CurrConns ?? "0"}
									/>
									<StatBox
										label="Total Conns"
										value={status.haproxy.info?.CumConns ?? "0"}
									/>
									<StatBox
										label="CPU Idle"
										value={
											status.haproxy.info?.Idle_pct
												? `${status.haproxy.info.Idle_pct}%`
												: "-"
										}
									/>
									<StatBox
										label="Pool Memory"
										value={
											status.haproxy.info?.PoolAlloc_MB
												? `${status.haproxy.info.PoolAlloc_MB} MB`
												: "-"
										}
									/>
								</div>

								{status.cloudflare?.enabled && (
									<AlertBlock
										type="info"
										icon={<Cloud className="size-4" />}
									>
										Cloudflare Proxy Mode active ({status.cloudflare.ipv4Count}{" "}
										IPv4 + {status.cloudflare.ipv6Count} IPv6 official ranges,
										source: {status.cloudflare.source})
										{status.cloudflare.originLock
											? " — Strict Origin Lock enabled (direct domain bypass silently dropped)."
											: " — Real visitor IP restored from CF-Connecting-IP."}
									</AlertBlock>
								)}

								{status.warnings && status.warnings.length > 0 && (
									<AlertBlock type="warning">
										<div className="space-y-1">
											<div className="font-medium">Compiler warnings</div>
											<ul className="list-disc pl-4 text-xs">
												{status.warnings.map((w, idx) => (
													<li key={`${idx}-${w}`}>{w}</li>
												))}
											</ul>
										</div>
									</AlertBlock>
								)}
							</>
						)}
					</TabsContent>

					<TabsContent value="tuning" className="pt-4">
						{tuningFetching && !isHydrated ? (
							<div
								role="status"
								className="flex items-center justify-center py-8 text-muted-foreground"
							>
								<Loader2 className="mr-2 size-4 animate-spin" />
								Loading HAProxy tuning…
							</div>
						) : tuningError ? (
							<AlertBlock type="error">
								{tuningErrorMessage}{" "}
								<Button
									variant="link"
									disabled={tuningFetching}
									onClick={() => {
										hydratedDataRef.current = null;
										setHydratedKey(null);
										void refetchTuning();
									}}
								>
									Retry
								</Button>
							</AlertBlock>
						) : !tuning || !isHydrated ? (
							<div
								role="status"
								className="flex items-center justify-center py-8 text-muted-foreground"
							>
								<Loader2 className="mr-2 size-4 animate-spin" />
								Loading HAProxy tuning…
							</div>
						) : (
							<form
								onSubmit={handleSave}
								noValidate
								className="flex flex-col gap-4"
							>
								<div className="grid sm:grid-cols-2 gap-4">
									<div className="space-y-2">
										<Label htmlFor="hp-maxconn">
											Max Connections (maxconn)
										</Label>
										<Input
											id="hp-maxconn"
											type="number"
											inputMode="numeric"
											aria-invalid={!!errors.maxconn}
											aria-describedby={
												errors.maxconn ? "hp-maxconn-error" : undefined
											}
											{...register("maxconn", {
												valueAsNumber: true,
												validate: (value) =>
													haproxyCoreTuningSchema.shape.maxconn.safeParse(value)
														.success ||
													"Enter a whole number from 100 to 1,000,000.",
											})}
										/>
										{errors.maxconn && (
											<p
												role="alert"
												id="hp-maxconn-error"
												className="text-sm text-destructive"
											>
												{errors.maxconn.message}
											</p>
										)}
									</div>
									<div className="space-y-2">
										<Label htmlFor="hp-threads">
											Worker Threads (0 = auto CPU cores)
										</Label>
										<Input
											id="hp-threads"
											type="number"
											inputMode="numeric"
											aria-invalid={!!errors.nbthread}
											aria-describedby={
												errors.nbthread ? "hp-threads-error" : undefined
											}
											{...register("nbthread", {
												valueAsNumber: true,
												validate: (value) =>
													haproxyCoreTuningSchema.shape.nbthread.safeParse(
														value,
													).success || "Enter a whole number from 0 to 1,024.",
											})}
										/>
										{errors.nbthread && (
											<p
												role="alert"
												id="hp-threads-error"
												className="text-sm text-destructive"
											>
												{errors.nbthread.message}
											</p>
										)}
									</div>
									<div className="space-y-2">
										<Label htmlFor="hp-balance">
											Default Load Balancing Algorithm
										</Label>
										<Controller
											name="defaultBalance"
											control={control}
											render={({ field }) => (
												<Select
													value={field.value}
													onValueChange={field.onChange}
												>
													<SelectTrigger id="hp-balance">
														<SelectValue />
													</SelectTrigger>
													<SelectContent>
														<SelectItem value="leastconn">
															leastconn (Recommended)
														</SelectItem>
														<SelectItem value="roundrobin">
															roundrobin
														</SelectItem>
														<SelectItem value="static-rr">static-rr</SelectItem>
														<SelectItem value="source">
															source (IP hash)
														</SelectItem>
														<SelectItem value="uri">uri</SelectItem>
														<SelectItem value="random">random</SelectItem>
														<SelectItem value="first">first</SelectItem>
													</SelectContent>
												</Select>
											)}
										/>
									</div>
									<div className="space-y-2">
										<Label htmlFor="hp-min-tls">Minimum TLS Version</Label>
										<Controller
											name="tlsMinVersion"
											control={control}
											render={({ field }) => (
												<Select
													value={field.value}
													onValueChange={field.onChange}
												>
													<SelectTrigger id="hp-min-tls">
														<SelectValue />
													</SelectTrigger>
													<SelectContent>
														<SelectItem value="TLSv1.2">
															TLS 1.2+ (Broad compatibility)
														</SelectItem>
														<SelectItem value="TLSv1.3">
															TLS 1.3 only (Maximum security)
														</SelectItem>
													</SelectContent>
												</Select>
											)}
										/>
									</div>
									<div className="space-y-2">
										<Label htmlFor="hp-t-connect">Connect Timeout</Label>
										<Input
											id="hp-t-connect"
											placeholder="5s"
											aria-invalid={!!errors.timeoutConnect}
											aria-describedby={
												errors.timeoutConnect
													? "hp-t-connect-error"
													: undefined
											}
											{...register("timeoutConnect", {
												validate: (v) =>
													haproxyTimeoutSchema.safeParse(v).success ||
													"Enter a valid duration (e.g. 5s, 1000ms) up to 24d.",
											})}
										/>
										{errors.timeoutConnect && (
											<p
												role="alert"
												id="hp-t-connect-error"
												className="text-sm text-destructive"
											>
												{errors.timeoutConnect.message}
											</p>
										)}
									</div>
									<div className="space-y-2">
										<Label htmlFor="hp-t-server">Client / Server Timeout</Label>
										<div className="grid grid-cols-2 gap-2">
											<Input
												aria-label="Client timeout"
												placeholder="60s"
												aria-invalid={!!errors.timeoutClient}
												aria-describedby={
													errors.timeoutClient ? "hp-t-cs-error" : undefined
												}
												{...register("timeoutClient", {
													validate: (v) =>
														haproxyTimeoutSchema.safeParse(v).success ||
														"Enter a valid client duration up to 24d.",
												})}
											/>
											<Input
												id="hp-t-server"
												aria-label="Server timeout"
												placeholder="60s"
												aria-invalid={!!errors.timeoutServer}
												aria-describedby={
													errors.timeoutServer ? "hp-t-cs-error" : undefined
												}
												{...register("timeoutServer", {
													validate: (v) =>
														haproxyTimeoutSchema.safeParse(v).success ||
														"Enter a valid server duration up to 24d.",
												})}
											/>
										</div>
										{(errors.timeoutClient || errors.timeoutServer) && (
											<p
												role="alert"
												id="hp-t-cs-error"
												className="text-sm text-destructive"
											>
												{errors.timeoutClient?.message ||
													errors.timeoutServer?.message}
											</p>
										)}
									</div>
									<div className="space-y-2">
										<Label htmlFor="hp-t-request">Request Header Timeout</Label>
										<Input
											id="hp-t-request"
											placeholder="10s"
											aria-invalid={!!errors.timeoutHttpRequest}
											aria-describedby={
												errors.timeoutHttpRequest
													? "hp-t-request-error"
													: undefined
											}
											{...register("timeoutHttpRequest", {
												validate: (v) =>
													haproxyTimeoutSchema.safeParse(v).success ||
													"Enter a valid duration (e.g. 10s) up to 24d.",
											})}
										/>
										{errors.timeoutHttpRequest && (
											<p
												role="alert"
												id="hp-t-request-error"
												className="text-sm text-destructive"
											>
												{errors.timeoutHttpRequest.message}
											</p>
										)}
									</div>
									<div className="space-y-2">
										<Label htmlFor="hp-t-keepalive">
											HTTP Keep-Alive Timeout
										</Label>
										<Input
											id="hp-t-keepalive"
											placeholder="10s"
											aria-invalid={!!errors.timeoutHttpKeepAlive}
											aria-describedby={
												errors.timeoutHttpKeepAlive
													? "hp-t-keepalive-error"
													: undefined
											}
											{...register("timeoutHttpKeepAlive", {
												validate: (v) =>
													haproxyTimeoutSchema.safeParse(v).success ||
													"Enter a valid duration (e.g. 10s) up to 24d.",
											})}
										/>
										{errors.timeoutHttpKeepAlive && (
											<p
												role="alert"
												id="hp-t-keepalive-error"
												className="text-sm text-destructive"
											>
												{errors.timeoutHttpKeepAlive.message}
											</p>
										)}
									</div>
									<div className="space-y-2">
										<Label htmlFor="hp-t-tunnel">
											WebSocket / Tunnel Timeout
										</Label>
										<Input
											id="hp-t-tunnel"
											placeholder="1h"
											aria-invalid={!!errors.timeoutTunnel}
											aria-describedby={
												errors.timeoutTunnel ? "hp-t-tunnel-error" : undefined
											}
											{...register("timeoutTunnel", {
												validate: (v) =>
													haproxyTimeoutSchema.safeParse(v).success ||
													"Enter a valid duration (e.g. 1h) up to 24d.",
											})}
										/>
										{errors.timeoutTunnel && (
											<p
												role="alert"
												id="hp-t-tunnel-error"
												className="text-sm text-destructive"
											>
												{errors.timeoutTunnel.message}
											</p>
										)}
									</div>
									<div className="space-y-2">
										<Label htmlFor="hp-hsts">
											Global HSTS Max-Age (seconds, 0 = off)
										</Label>
										<Input
											id="hp-hsts"
											type="number"
											inputMode="numeric"
											aria-invalid={!!errors.hstsMaxAge}
											aria-describedby={
												errors.hstsMaxAge ? "hp-hsts-error" : undefined
											}
											{...register("hstsMaxAge", {
												valueAsNumber: true,
												validate: (value) =>
													haproxyCoreTuningSchema.shape.hstsMaxAge.safeParse(
														value,
													).success ||
													"Enter a whole number from 0 to 63,072,000.",
											})}
										/>
										{errors.hstsMaxAge && (
											<p
												role="alert"
												id="hp-hsts-error"
												className="text-sm text-destructive"
											>
												{errors.hstsMaxAge.message}
											</p>
										)}
									</div>
								</div>

								<div className="grid sm:grid-cols-3 gap-4 rounded-lg border p-4">
									<div className="flex items-center justify-between gap-2">
										<Label htmlFor="hp-http3" className="cursor-pointer">
											HTTP/3 (QUIC)
										</Label>
										<Controller
											name="http3"
											control={control}
											render={({ field }) => (
												<Switch
													id="hp-http3"
													checked={field.value}
													onCheckedChange={field.onChange}
												/>
											)}
										/>
									</div>
									<div className="flex items-center justify-between gap-2">
										<Label htmlFor="hp-comp" className="cursor-pointer">
											Stateless Gzip (libslz)
										</Label>
										<Controller
											name="enableCompression"
											control={control}
											render={({ field }) => (
												<Switch
													id="hp-comp"
													checked={field.value}
													onCheckedChange={field.onChange}
												/>
											)}
										/>
									</div>
									<div className="flex items-center justify-between gap-2">
										<Label htmlFor="hp-sec" className="cursor-pointer">
											Default Security Headers
										</Label>
										<Controller
											name="enableSecurityHeaders"
											control={control}
											render={({ field }) => (
												<Switch
													id="hp-sec"
													checked={field.value}
													onCheckedChange={field.onChange}
												/>
											)}
										/>
									</div>
								</div>

								<fieldset className="flex min-w-0 flex-col gap-4 rounded-lg border p-4">
									<legend className="flex items-center gap-1.5 px-1 font-medium">
										<Cloud aria-hidden="true" className="size-4" />
										Cloudflare Integration
									</legend>
									<div className="flex items-center justify-between gap-4">
										<div className="space-y-0.5">
											<Label htmlFor="hp-cf-mode" className="cursor-pointer">
												Cloudflare Proxy Mode (Orange Cloud)
											</Label>
											<p className="text-xs text-muted-foreground">
												Auto-syncs official Cloudflare IPv4/IPv6 ranges every
												24h, restores real client IPs from{" "}
												<code>CF-Connecting-IP</code> (preventing header
												spoofing), exempts Cloudflare PoPs from L4 connection
												limits while tracking visitors per-IP at L7, and avoids
												SSL redirect loops.
											</p>
										</div>
										<Controller
											name="cloudflareMode"
											control={control}
											render={({ field }) => (
												<Switch
													id="hp-cf-mode"
													checked={field.value}
													onCheckedChange={(checked) => {
														field.onChange(checked);
														if (!checked) {
															setValue("cloudflareOriginLock", false, {
																shouldDirty: true,
															});
														}
													}}
												/>
											)}
										/>
									</div>
									<div className="flex items-center justify-between gap-4">
										<div className="space-y-0.5">
											<Label
												htmlFor="hp-cf-origin-lock"
												className="cursor-pointer"
											>
												Strict Origin Lock (Cloudflare-Only Domains)
											</Label>
											<p className="text-xs text-muted-foreground">
												Silently drops direct-to-IP domain requests at TCP L4
												(:443) and HTTP (:80) unless they originate from
												Cloudflare or a trusted proxy — blocking WAF bypass
												while keeping your secret IP break-glass login URL
												reachable. Enable only once all domains are proxied
												through Cloudflare.
											</p>
										</div>
										<Controller
											name="cloudflareOriginLock"
											control={control}
											render={({ field }) => (
												<Switch
													id="hp-cf-origin-lock"
													disabled={!cloudflareEnabled}
													checked={cloudflareEnabled && field.value}
													onCheckedChange={field.onChange}
												/>
											)}
										/>
									</div>
									<div className="flex flex-wrap items-center justify-between gap-2 pt-1">
										<p className="text-xs text-muted-foreground">
											Recommended Cloudflare settings: SSL{" "}
											<strong>Full (Strict)</strong>, HTTP/2 to Origin ON,
											WebSockets ON.
										</p>
										<Button
											type="button"
											variant="outline"
											size="sm"
											disabled={!cloudflareEnabled}
											onClick={() => {
												setValue("timeoutClient", "100s", {
													shouldDirty: true,
												});
												setValue("timeoutServer", "100s", {
													shouldDirty: true,
												});
												setValue("timeoutHttpKeepAlive", "65s", {
													shouldDirty: true,
												});
												toast.success(
													"Applied Cloudflare optimal timeouts (100s client/server, 65s keep-alive). Click Save to apply.",
												);
											}}
										>
											Apply Cloudflare Timeouts (100s / 65s)
										</Button>
									</div>
								</fieldset>

								<fieldset className="flex min-w-0 flex-col gap-4 rounded-lg border p-4">
									<legend className="px-1 font-medium">Traffic limits</legend>
									<div className="flex items-center justify-between gap-4">
										<Label htmlFor="hp-protection" className="cursor-pointer">
											Per-IP flood protection
										</Label>
										<Controller
											name="enableFloodProtection"
											control={control}
											render={({ field }) => (
												<Switch
													id="hp-protection"
													checked={field.value}
													onCheckedChange={(checked) => {
														if (!checked) restoreInvalidLimits();
														field.onChange(checked);
													}}
												/>
											)}
										/>
									</div>
									<p
										className="text-sm text-muted-foreground"
										id="hp-limit-help"
									>
										{protectionEnabled
											? "Each IP (IPv4 /32, IPv6 /64) shares its limits across sites. Set a ceiling to 0 to disable that check."
											: "Per-IP limits are off. The backend connection limit still applies."}
									</p>
									<div className="grid gap-4 sm:grid-cols-2">
										{limitFields.map(([key, label]) => {
											const disabled =
												!protectionEnabled && key !== "maxServerConn";
											const error = errors[key]?.message;
											return (
												<div
													className="flex min-w-0 flex-col gap-2"
													key={key}
													data-invalid={!!error}
												>
													<Label htmlFor={`hp-${key}`}>{label}</Label>
													<Input
														id={`hp-${key}`}
														type="number"
														inputMode="numeric"
														disabled={disabled}
														aria-invalid={!!error}
														aria-describedby={
															error
																? `hp-limit-help hp-${key}-error`
																: "hp-limit-help"
														}
														{...register(key, {
															valueAsNumber: true,
															validate: (value) =>
																haproxyLimitsSchema.shape[key].safeParse(value)
																	.success ||
																(key === "floodTableSize"
																	? "Enter 1,024 to 1,000,000 IPs."
																	: key.endsWith("RatePerIP")
																		? "Enter a whole number from 0 to 10,000,000."
																		: "Enter a whole number from 0 to 1,000,000."),
														})}
													/>
													{error && (
														<p
															role="alert"
															id={`hp-${key}-error`}
															className="text-sm text-destructive"
														>
															{error}
														</p>
													)}
												</div>
											);
										})}
									</div>
									<div className="flex min-w-0 flex-col gap-2">
										<Label htmlFor="hp-proxies">Trusted proxies</Label>
										<Textarea
											id="hp-proxies"
											disabled={!protectionEnabled}
											spellCheck={false}
											placeholder="192.0.2.10&#10;2001:db8:1234::/48"
											aria-invalid={!!errors.trustedProxies}
											aria-describedby={
												errors.trustedProxies
													? "hp-proxy-help hp-proxy-error"
													: "hp-proxy-help"
											}
											{...register("trustedProxies", {
												validate: (value) => {
													const peers = splitProxies(value);
													if (peers.length > 256)
														return "Enter up to 256 IPs or networks.";
													const index = peers.findIndex(
														(peer) =>
															!trustedProxySchema.safeParse(peer).success,
													);
													return (
														index === -1 ||
														`Entry ${index + 1} must be an IPv4 or IPv6 address or CIDR.`
													);
												},
											})}
										/>
										{errors.trustedProxies && (
											<p
												role="alert"
												id="hp-proxy-error"
												className="text-sm text-destructive"
											>
												{errors.trustedProxies.message}
											</p>
										)}
										<p
											id="hp-proxy-help"
											className="text-sm text-muted-foreground"
										>
											Enter one IP or CIDR per line. These peers and loopback
											skip per-IP limits. Forwarded header trust is configured
											separately.
										</p>
									</div>
								</fieldset>
								<DialogFooter>
									<Button
										type="submit"
										disabled={
											tuningFetching ||
											tuningError ||
											isSaving ||
											isRefreshingAfterSave
										}
										isLoading={isSaving || isRefreshingAfterSave}
									>
										Save &amp; Apply Hitless Reload
									</Button>
								</DialogFooter>
							</form>
						)}
					</TabsContent>

					<TabsContent value="config" className="space-y-3 pt-4">
						<div className="flex justify-end gap-2">
							<Button
								variant="outline"
								size="sm"
								onClick={() => refetchConfig()}
								disabled={configFetching}
							>
								<RefreshCcw className="size-3.5 mr-1.5" />
								Refresh
							</Button>
							<Button
								variant="outline"
								size="sm"
								disabled={!generatedConfig}
								onClick={() => {
									if (generatedConfig) {
										copy(generatedConfig);
										toast.success("Copied haproxy.cfg to clipboard");
									}
								}}
							>
								<Copy className="size-3.5 mr-1.5" />
								Copy
							</Button>
						</div>
						{configPending ? (
							<div className="flex items-center justify-center py-8 text-muted-foreground">
								<Loader2 className="mr-2 size-4 animate-spin" />
								Reading generated haproxy.cfg...
							</div>
						) : configIsError ? (
							<AlertBlock
								type="error"
								icon={<AlertTriangle className="size-4" />}
							>
								Failed to read generated haproxy.cfg:{" "}
								{configError?.message || "Unknown error"}
							</AlertBlock>
						) : (
							<CodeEditor
								language="properties"
								value={generatedConfig || "HAProxy config not available"}
								disabled
								wrapperClassName="h-96 font-mono"
							/>
						)}
					</TabsContent>
				</Tabs>
			</DialogContent>
		</Dialog>
	);
};

const StatBox = ({
	label,
	value,
}: {
	label: string;
	value: string | number;
}) => (
	<div className="rounded-lg border p-3 bg-card">
		<div className="text-xs text-muted-foreground">{label}</div>
		<div className="text-lg font-semibold mt-0.5">{value}</div>
	</div>
);
