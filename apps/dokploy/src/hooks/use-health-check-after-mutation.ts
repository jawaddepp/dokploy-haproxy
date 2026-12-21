import { useCallback, useEffect, useRef, useState } from "react";
import { toast } from "sonner";

const HEALTH_CHECK_URL = "/api/health";

export interface UseHealthCheckAfterMutationOptions {
	/**
	 * Delay in ms before starting to poll the health endpoint.
	 * Gives time for the service (e.g. HAProxy) to restart.
	 * @default 5000
	 */
	initialDelay?: number;
	/**
	 * Delay in ms between each health check poll.
	 * @default 2000
	 */
	pollInterval?: number;
	/**
	 * Maximum number of health check attempts before timing out.
	 * @default 60
	 */
	maxAttempts?: number;
	/**
	 * Message shown in toast when the operation completes successfully.
	 */
	successMessage: string;
	/**
	 * Callback when health check passes. Use for refetching data.
	 */
	onSuccess?: () => void | Promise<void>;
	/**
	 * If true, reloads the page when health check passes (e.g. for server update).
	 * @default false
	 */
	reloadOnSuccess?: boolean;
}

export const useHealthCheckAfterMutation = ({
	initialDelay = 5000,
	pollInterval = 2000,
	maxAttempts = 60,
	successMessage,
	onSuccess,
	reloadOnSuccess = false,
}: UseHealthCheckAfterMutationOptions) => {
	const [isExecuting, setIsExecuting] = useState(false);
	const mountedRef = useRef(true);
	const timerRef = useRef<ReturnType<typeof setTimeout> | null>(null);
	const timerResolveRef = useRef<(() => void) | null>(null);
	const abortControllerRef = useRef<AbortController | null>(null);

	const clearPendingTimer = useCallback(() => {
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
				clearPendingTimer();
				if (!mountedRef.current) {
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
		[clearPendingTimer],
	);

	useEffect(() => {
		mountedRef.current = true;
		return () => {
			mountedRef.current = false;
			abortControllerRef.current?.abort();
			abortControllerRef.current = null;
			clearPendingTimer();
		};
	}, [clearPendingTimer]);

	const checkHealth = useCallback(async (): Promise<boolean> => {
		const controller = new AbortController();
		abortControllerRef.current = controller;
		const timeoutId = setTimeout(() => controller.abort(), 5000);
		try {
			const response = await fetch(HEALTH_CHECK_URL, {
				signal: controller.signal,
			});
			return response.ok;
		} catch {
			return false;
		} finally {
			clearTimeout(timeoutId);
			if (abortControllerRef.current === controller) {
				abortControllerRef.current = null;
			}
		}
	}, []);

	const pollUntilHealthy = useCallback(async (): Promise<void> => {
		for (let attempt = 0; attempt < maxAttempts; attempt++) {
			if (!mountedRef.current) return;
			const isHealthy = await checkHealth();
			if (!mountedRef.current) return;

			if (isHealthy) {
				toast.success(successMessage);

				if (reloadOnSuccess) {
					await waitCancellable(2000);
					if (mountedRef.current) {
						window.location.reload();
					}
				} else {
					await onSuccess?.();
				}
				return;
			}

			if (attempt + 1 < maxAttempts) {
				await waitCancellable(pollInterval);
			}
		}

		if (mountedRef.current) {
			throw new Error(
				"Timed out waiting for the server to become healthy. Please refresh the page to check status.",
			);
		}
	}, [
		checkHealth,
		maxAttempts,
		successMessage,
		reloadOnSuccess,
		onSuccess,
		pollInterval,
		waitCancellable,
	]);

	const execute = useCallback(
		async <T>(mutationFn: () => Promise<T>): Promise<T> => {
			setIsExecuting(true);

			try {
				const result = await mutationFn();

				// Give time for the service to restart before polling
				await waitCancellable(initialDelay);
				if (!mountedRef.current) {
					return result;
				}

				await pollUntilHealthy();

				return result;
			} finally {
				if (mountedRef.current) {
					setIsExecuting(false);
				}
			}
		},
		[initialDelay, pollUntilHealthy, waitCancellable],
	);

	return { execute, isExecuting };
};
