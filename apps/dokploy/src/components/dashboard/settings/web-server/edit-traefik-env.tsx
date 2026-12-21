import { standardSchemaResolver as zodResolver } from "@hookform/resolvers/standard-schema";
import { useEffect, useState } from "react";
import { useForm } from "react-hook-form";
import { toast } from "sonner";
import { z } from "zod";
import { AlertBlock } from "~/components/shared/alert-block";
import { CodeEditor } from "~/components/shared/code-editor";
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
import {
	Form,
	FormControl,
	FormField,
	FormItem,
	FormLabel,
	FormMessage,
} from "~/components/ui/form";
import { useHealthCheckAfterMutation } from "~/hooks/use-health-check-after-mutation";
import { api } from "~/utils/api";

const schema = z.object({
	env: z.string(),
});

type Schema = z.infer<typeof schema>;

interface Props {
	children?: React.ReactNode;
	serverId?: string;
}

export const EditTraefikEnv = ({ children, serverId }: Props) => {
	const [isOpen, setIsOpen] = useState(false);
	const [canEdit, setCanEdit] = useState(true);

	const {
		data,
		isLoading: isLoadingEnv,
		isError: isReadError,
		error: readError,
		refetch,
	} = api.settings.readTraefikEnv.useQuery(
		{
			serverId,
		},
		{
			enabled: isOpen,
		},
	);

	const { mutateAsync, isPending, error, isError } =
		api.settings.writeTraefikEnv.useMutation();

	const {
		execute: executeWithHealthCheck,
		isExecuting: isHealthCheckExecuting,
	} = useHealthCheckAfterMutation({
		initialDelay: 5000,
		successMessage: "HAProxy Env Updated",
		onSuccess: async () => {
			await refetch();
		},
	});

	const handleOpenChange = (open: boolean) => {
		setIsOpen(open);
		if (!open) {
			setCanEdit(true);
		}
	};

	const form = useForm<Schema>({
		defaultValues: {
			env: data || "",
		},
		disabled: canEdit,
		resolver: zodResolver(schema),
	});

	useEffect(() => {
		if (data !== undefined) {
			form.reset({
				env: data,
			});
		}
	}, [form, form.reset, data]);

	const onSubmit = async (data: Schema) => {
		try {
			await executeWithHealthCheck(() =>
				mutateAsync({
					env: data.env,
					serverId,
				}),
			);
		} catch (err) {
			toast.error(
				err instanceof Error
					? err.message
					: "Error updating the HAProxy env",
			);
		}
	};

	// Add keyboard shortcut for Ctrl+S/Cmd+S (only when dialog is open)
	useEffect(() => {
		if (!isOpen) return;
		const handleKeyDown = (e: KeyboardEvent) => {
			if (
				(e.ctrlKey || e.metaKey) &&
				e.code === "KeyS" &&
				!isPending &&
				!isHealthCheckExecuting &&
				!isLoadingEnv &&
				!isReadError &&
				!canEdit
			) {
				e.preventDefault();
				form.handleSubmit(onSubmit)();
			}
		};

		document.addEventListener("keydown", handleKeyDown);
		return () => {
			document.removeEventListener("keydown", handleKeyDown);
		};
	}, [
		isOpen,
		form,
		onSubmit,
		isPending,
		isHealthCheckExecuting,
		isLoadingEnv,
		isReadError,
		canEdit,
	]);

	return (
		<Dialog open={isOpen} onOpenChange={handleOpenChange}>
			<DialogTrigger asChild>{children}</DialogTrigger>
			<DialogContent className="sm:max-w-4xl">
				<DialogHeader>
					<DialogTitle>Update HAProxy Environment</DialogTitle>
					<DialogDescription>
						Update the HAProxy environment variables
					</DialogDescription>
				</DialogHeader>
				{isReadError && (
					<AlertBlock type="error">
						{readError?.message || "Failed to load current HAProxy environment variables"}
					</AlertBlock>
				)}
				{isError && <AlertBlock type="error">{error?.message}</AlertBlock>}

				<Form {...form}>
					<form
						id="hook-form-update-server-traefik-config"
						onSubmit={form.handleSubmit(onSubmit)}
						className="w-full space-y-4 relative overflow-auto"
					>
						<div className="flex flex-col">
							<FormField
								control={form.control}
								name="env"
								render={({ field }) => (
									<FormItem className="relative">
										<FormLabel>Env</FormLabel>
										<FormControl>
											<CodeEditor
												language="properties"
												wrapperClassName="h-140 font-mono"
												placeholder={`# Optional ACME DNS-01 provider credentials (lego) & proxy runtime env
CF_DNS_API_TOKEN=your-cloudflare-api-token
TZ=UTC
DOKPLOY_ENTRY_ALLOW_WEBHOOKS=false`}
												{...field}
											/>
										</FormControl>

										<pre>
											<FormMessage />
										</pre>
										<div className="flex justify-end absolute z-50 right-6 top-0">
											<Button
												className="shadow-xs"
												variant="secondary"
												type="button"
												disabled={isLoadingEnv || isReadError}
												onClick={async () => {
													setCanEdit(!canEdit);
												}}
											>
												{canEdit ? "Unlock" : "Lock"}
											</Button>
										</div>
									</FormItem>
								)}
							/>
						</div>
					</form>

					<DialogFooter>
						<Button
							isLoading={isPending || isHealthCheckExecuting}
							disabled={
								canEdit ||
								isLoadingEnv ||
								isReadError ||
								isPending ||
								isHealthCheckExecuting
							}
							form="hook-form-update-server-traefik-config"
							type="submit"
						>
							Update
						</Button>
					</DialogFooter>
				</Form>
			</DialogContent>
		</Dialog>
	);
};
