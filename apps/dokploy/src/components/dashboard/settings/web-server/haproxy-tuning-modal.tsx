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
import { api } from "~/utils/api";

interface Props {
	children?: React.ReactNode;
	serverId?: string;
}

type BalanceAlgo =
	| "leastconn"
	| "roundrobin"
	| "source"
	| "uri"
	| "first"
	| "random";

type TLSMinVersion = "TLSv1.2" | "TLSv1.3";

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

	const { data: tuning, refetch: refetchTuning } =
		api.settings.readHaproxyTuning.useQuery({ serverId }, { enabled: isOpen });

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
	const [timeoutHttpKeepAlive, setTimeoutHttpKeepAlive] = useState("15s");
	const [enableCompression, setEnableCompression] = useState(true);
	const [enableSecurityHeaders, setEnableSecurityHeaders] = useState(true);
	const [hstsMaxAge, setHstsMaxAge] = useState(0);

	useEffect(() => {
		if (!tuning) return;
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
	}, [tuning]);

	const handleSave = async () => {
		try {
			await saveTuning({
				serverId,
				tuning: {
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
					customGlobal: tuning?.customGlobal,
					customDefaults: tuning?.customDefaults,
				},
			});
			toast.success("HAProxy tuning saved (hitless reload triggered)");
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
	};

	return (
		<Dialog open={isOpen} onOpenChange={setIsOpen}>
			<DialogTrigger asChild>{children}</DialogTrigger>
			<DialogContent className="sm:max-w-4xl max-h-[88vh] overflow-y-auto">
				<DialogHeader>
					<DialogTitle className="flex items-center gap-2">
						<Gauge className="size-5" />
						HAProxy Engine &amp; Tuning
						{status?.haproxy?.running && (
							<Badge variant="green" className="ml-2">
								v{status.haproxy.version} Active
							</Badge>
						)}
					</DialogTitle>
					<DialogDescription>
						Live HAProxy 3.4 LTS status, zero-downtime performance tuning, and
						compiled configuration preview.
					</DialogDescription>
				</DialogHeader>

				<Tabs value={activeTab} onValueChange={setActiveTab} className="w-full">
					<TabsList className="grid w-full grid-cols-3">
						<TabsTrigger value="status" className="gap-1.5">
							<Activity className="size-4" />
							Live Status
						</TabsTrigger>
						<TabsTrigger value="tuning" className="gap-1.5">
							<ShieldCheck className="size-4" />
							Performance &amp; TLS
						</TabsTrigger>
						<TabsTrigger value="config" className="gap-1.5">
							<FileCode2 className="size-4" />
							Generated haproxy.cfg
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

					<TabsContent value="tuning" className="space-y-4 pt-4">
						<div className="grid sm:grid-cols-2 gap-4">
							<div className="space-y-2">
								<Label htmlFor="hp-maxconn">Max Connections (maxconn)</Label>
								<Input
									id="hp-maxconn"
									type="number"
									value={maxconn}
									onChange={(e) => setMaxconn(Number(e.target.value) || 20000)}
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
								<Label>Default Load Balancing Algorithm</Label>
								<Select
									value={defaultBalance}
									onValueChange={(v) => setDefaultBalance(v as BalanceAlgo)}
								>
									<SelectTrigger>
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
								<Label>Minimum TLS Version</Label>
								<Select
									value={tlsMinVersion}
									onValueChange={(v) => setTlsMinVersion(v as TLSMinVersion)}
								>
									<SelectTrigger>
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
										value={timeoutClient}
										onChange={(e) => setTimeoutClient(e.target.value)}
										placeholder="60s"
									/>
									<Input
										id="hp-t-server"
										value={timeoutServer}
										onChange={(e) => setTimeoutServer(e.target.value)}
										placeholder="60s"
									/>
								</div>
							</div>
							<div className="space-y-2">
								<Label htmlFor="hp-t-tunnel">WebSocket / Tunnel Timeout</Label>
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
									onChange={(e) => setHstsMaxAge(Number(e.target.value) || 0)}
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

						<DialogFooter>
							<Button onClick={handleSave} isLoading={isSaving}>
								Save &amp; Apply Hitless Reload
							</Button>
						</DialogFooter>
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
