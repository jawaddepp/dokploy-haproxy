import {
	haproxyLimitsSchema,
	trustedProxySchema,
} from "@dokploy/server/utils/traefik/haproxy-limits";
import {
	Activity,
	AlertTriangle,
	CheckCircle2,
	Copy,
	FileCode2,
	Gauge,
	Loader2,
	RefreshCcw,
	ShieldCheck,
} from "lucide-react";
import { useEffect, useState } from "react";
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

type BalanceAlgo =
	"leastconn" | "roundrobin" | "source" | "uri" | "first" | "random";

type TLSMinVersion = "TLSv1.2" | "TLSv1.3";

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

export const HaproxyTuningModal = ({ children, serverId }: Props) => {
	const [isOpen, setIsOpen] = useState(false);
	const [activeTab, setActiveTab] = useState("status");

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
	} = api.settings.readHaproxyTuning.useQuery(
		{ serverId },
		{ enabled: isOpen, refetchOnWindowFocus: false },
	);

	const {
		data: generatedConfig,
		isPending: configPending,
		isError: configIsError,
		error: configError,
		refetch: refetchConfig,
	} = api.settings.readGeneratedHaproxyConfig.useQuery(
		{ serverId },
		{ enabled: isOpen && activeTab === "config" },
	);

	const { mutateAsync: saveTuning, isPending: isSaving } =
		api.settings.updateHaproxyTuning.useMutation();

	const [maxconn, setMaxconn] = useState(20000);
	const [nbthread, setNbthread] = useState(0);
	const [http3, setHttp3] = useState(true);
	const [defaultBalance, setDefaultBalance] =
		useState<BalanceAlgo>("leastconn");
	const [tlsMinVersion, setTlsMinVersion] = useState<TLSMinVersion>("TLSv1.2");
	const [timeoutConnect, setTimeoutConnect] = useState("5s");
	const [timeoutClient, setTimeoutClient] = useState("60s");
	const [timeoutServer, setTimeoutServer] = useState("60s");
	const [timeoutTunnel, setTimeoutTunnel] = useState("1h");
	const [timeoutHttpRequest, setTimeoutHttpRequest] = useState("10s");
	const [timeoutHttpKeepAlive, setTimeoutHttpKeepAlive] = useState("10s");
	const [enableCompression, setEnableCompression] = useState(true);
	const [enableSecurityHeaders, setEnableSecurityHeaders] = useState(true);
	const [hstsMaxAge, setHstsMaxAge] = useState(0);
	const {
		register,
		control,
		handleSubmit,
		getValues,
		resetField,
		reset,
		watch,
		formState: { errors },
	} = useForm({
		mode: "onBlur",
		defaultValues: { ...haproxyLimitsSchema.parse({}), trustedProxies: "" },
	});
	const protectionEnabled = watch("enableFloodProtection");

	useEffect(() => {
		if (!isOpen || !tuning) return;
		const limits = haproxyLimitsSchema.parse(tuning);
		reset({ ...limits, trustedProxies: limits.trustedProxies.join("\n") });
		setMaxconn(tuning.maxconn);
		setNbthread(tuning.nbthread);
		setHttp3(tuning.http3);
		setDefaultBalance(tuning.defaultBalance);
		setTlsMinVersion(tuning.tlsMinVersion);
		setTimeoutConnect(tuning.timeoutConnect);
		setTimeoutClient(tuning.timeoutClient);
		setTimeoutServer(tuning.timeoutServer);
		setTimeoutTunnel(tuning.timeoutTunnel);
		setTimeoutHttpRequest(tuning.timeoutHttpRequest);
		setTimeoutHttpKeepAlive(tuning.timeoutHttpKeepAlive);
		setEnableCompression(tuning.enableCompression);
		setEnableSecurityHeaders(tuning.enableSecurityHeaders);
		setHstsMaxAge(tuning.hstsMaxAge);
	}, [isOpen, reset, tuning]);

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

	const handleSave = handleSubmit(async ({ trustedProxies, ...limits }) => {
		if (!tuning) return;
		try {
			await saveTuning({
				serverId,
				tuning: {
					...tuning,
					...limits,
					trustedProxies: splitProxies(trustedProxies),
					maxconn,
					nbthread,
					http3,
					defaultBalance,
					tlsMinVersion,
					timeoutConnect,
					timeoutClient,
					timeoutServer,
					timeoutTunnel,
					timeoutHttpRequest,
					timeoutHttpKeepAlive,
					enableCompression,
					enableSecurityHeaders,
					hstsMaxAge,
				},
			});
			toast.success(
				"HAProxy tuning saved. The controller will validate it before applying.",
			);
			await refetchTuning();
			// Wait past the controller's 250ms debounce so live status & haproxy.cfg reflect the new reload.
			await new Promise((resolve) => setTimeout(resolve, 600));
			await Promise.all([refetchStatus(), refetchConfig()]);
		} catch (error) {
			toast.error(
				error instanceof Error
					? error.message
					: "Failed to save HAProxy tuning",
			);
		}
	});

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

								{status.warnings && status.warnings.length > 0 && (
									<AlertBlock type="warning">
										<div className="space-y-1">
											<div className="font-medium">Compiler warnings</div>
											<ul className="list-disc pl-4 text-xs">
												{status.warnings.map((w) => (
													<li key={w}>{w}</li>
												))}
											</ul>
										</div>
									</AlertBlock>
								)}
							</>
						)}
					</TabsContent>

					<TabsContent value="tuning" className="pt-4">
						{tuningError ? (
							<AlertBlock type="error">
								Unable to load HAProxy tuning. Check haproxy-tuning.yml and try
								again.{" "}
								<Button variant="link" onClick={() => refetchTuning()}>
									Retry
								</Button>
							</AlertBlock>
						) : !tuning ? (
							<p role="status">Loading HAProxy tuning…</p>
						) : (
							<form onSubmit={handleSave} className="flex flex-col gap-4">
								<div className="grid sm:grid-cols-2 gap-4">
									<div className="space-y-2">
										<Label htmlFor="hp-maxconn">
											Max Connections (maxconn)
										</Label>
										<Input
											id="hp-maxconn"
											type="number"
											value={maxconn}
											onChange={(e) =>
												setMaxconn(Number(e.target.value) || 20000)
											}
										/>
									</div>
									<div className="space-y-2">
										<Label htmlFor="hp-threads">
											Worker Threads (0 = auto CPU cores)
										</Label>
										<Input
											id="hp-threads"
											type="number"
											value={nbthread}
											onChange={(e) => setNbthread(Number(e.target.value) || 0)}
										/>
									</div>
									<div className="space-y-2">
										<Label htmlFor="hp-balance">
											Default Load Balancing Algorithm
										</Label>
										<Select
											value={defaultBalance}
											onValueChange={(v) => setDefaultBalance(v as BalanceAlgo)}
										>
											<SelectTrigger id="hp-balance">
												<SelectValue />
											</SelectTrigger>
											<SelectContent>
												<SelectItem value="leastconn">
													leastconn (Recommended)
												</SelectItem>
												<SelectItem value="roundrobin">roundrobin</SelectItem>
												<SelectItem value="source">source (IP hash)</SelectItem>
												<SelectItem value="uri">uri</SelectItem>
												<SelectItem value="random">random</SelectItem>
												<SelectItem value="first">first</SelectItem>
											</SelectContent>
										</Select>
									</div>
									<div className="space-y-2">
										<Label htmlFor="hp-min-tls">Minimum TLS Version</Label>
										<Select
											value={tlsMinVersion}
											onValueChange={(v) =>
												setTlsMinVersion(v as TLSMinVersion)
											}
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
									</div>
									<div className="space-y-2">
										<Label htmlFor="hp-t-connect">Connect Timeout</Label>
										<Input
											id="hp-t-connect"
											value={timeoutConnect}
											onChange={(e) => setTimeoutConnect(e.target.value)}
											placeholder="5s"
										/>
									</div>
									<div className="space-y-2">
										<Label htmlFor="hp-t-server">Client / Server Timeout</Label>
										<div className="grid grid-cols-2 gap-2">
											<Input
												aria-label="Client timeout"
												value={timeoutClient}
												onChange={(e) => setTimeoutClient(e.target.value)}
												placeholder="60s"
											/>
											<Input
												id="hp-t-server"
												aria-label="Server timeout"
												value={timeoutServer}
												onChange={(e) => setTimeoutServer(e.target.value)}
												placeholder="60s"
											/>
										</div>
									</div>
									<div className="space-y-2">
										<Label htmlFor="hp-t-request">Request Header Timeout</Label>
										<Input
											id="hp-t-request"
											value={timeoutHttpRequest}
											onChange={(e) => setTimeoutHttpRequest(e.target.value)}
											placeholder="10s"
										/>
									</div>
									<div className="space-y-2">
										<Label htmlFor="hp-t-keepalive">
											HTTP Keep-Alive Timeout
										</Label>
										<Input
											id="hp-t-keepalive"
											value={timeoutHttpKeepAlive}
											onChange={(e) => setTimeoutHttpKeepAlive(e.target.value)}
											placeholder="10s"
										/>
									</div>
									<div className="space-y-2">
										<Label htmlFor="hp-t-tunnel">
											WebSocket / Tunnel Timeout
										</Label>
										<Input
											id="hp-t-tunnel"
											value={timeoutTunnel}
											onChange={(e) => setTimeoutTunnel(e.target.value)}
											placeholder="1h"
										/>
									</div>
									<div className="space-y-2">
										<Label htmlFor="hp-hsts">
											Global HSTS Max-Age (seconds, 0 = off)
										</Label>
										<Input
											id="hp-hsts"
											type="number"
											value={hstsMaxAge}
											onChange={(e) =>
												setHstsMaxAge(Number(e.target.value) || 0)
											}
										/>
									</div>
								</div>

								<div className="grid sm:grid-cols-3 gap-4 rounded-lg border p-4">
									<div className="flex items-center justify-between gap-2">
										<Label htmlFor="hp-http3" className="cursor-pointer">
											HTTP/3 (QUIC)
										</Label>
										<Switch
											id="hp-http3"
											checked={http3}
											onCheckedChange={setHttp3}
										/>
									</div>
									<div className="flex items-center justify-between gap-2">
										<Label htmlFor="hp-comp" className="cursor-pointer">
											Stateless Gzip (libslz)
										</Label>
										<Switch
											id="hp-comp"
											checked={enableCompression}
											onCheckedChange={setEnableCompression}
										/>
									</div>
									<div className="flex items-center justify-between gap-2">
										<Label htmlFor="hp-sec" className="cursor-pointer">
											Default Security Headers
										</Label>
										<Switch
											id="hp-sec"
											checked={enableSecurityHeaders}
											onCheckedChange={setEnableSecurityHeaders}
										/>
									</div>
								</div>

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
											? "Each IP shares its limits across sites. Set a ceiling to 0 to disable that check."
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
															error ? `hp-${key}-error` : "hp-limit-help"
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
											aria-describedby="hp-proxy-help hp-proxy-error"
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
									<Button type="submit" isLoading={isSaving}>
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
								disabled={configPending}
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
										navigator.clipboard.writeText(generatedConfig);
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
