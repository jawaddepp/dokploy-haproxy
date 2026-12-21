import { createRequire } from "node:module";

export interface PtyOptions {
	name?: string;
	cols?: number;
	rows?: number;
	cwd?: string;
	env?: Record<string, string | undefined>;
}

export interface PtyProcess {
	onData: (listener: (data: string) => void) => void;
	onExit: (
		listener: (event: { exitCode: number; signal?: number }) => void,
	) => void;
	write: (data: string) => void;
	resize: (cols: number, rows: number) => void;
	kill: (signal?: string) => void;
}

interface BunTerminalHandle {
	write: (data: string | Uint8Array) => number;
	resize: (cols: number, rows: number) => void;
	close: () => void;
}

interface BunSpawnSubprocess {
	terminal?: BunTerminalHandle;
	kill: (signal?: number | string) => void;
	exited: Promise<number>;
}

interface BunSpawnRuntime {
	spawn: (
		cmd: string[],
		options: {
			cwd?: string;
			env?: Record<string, string | undefined>;
			terminal: {
				cols: number;
				rows: number;
				data: (terminal: BunTerminalHandle, chunk: Uint8Array) => void;
			};
		},
	) => BunSpawnSubprocess;
}

const getBunSpawn = (): BunSpawnRuntime["spawn"] | undefined =>
	(globalThis as unknown as { Bun?: BunSpawnRuntime }).Bun?.spawn;

/**
 * Spawns a command attached to a real pseudo-terminal (PTY).
 * On Bun, uses native `Bun.spawn({ terminal })` (zero C++ `node-pty` dependency).
 * Falls back to `node-pty` only when invoked under Node.js (e.g. local dev/tests).
 */
export const spawnPty = (
	command: string,
	args: string[],
	options: PtyOptions = {},
): PtyProcess => {
	const bunSpawn = getBunSpawn();
	const cols = options.cols ?? 80;
	const rows = options.rows ?? 24;

	if (bunSpawn) {
		const dataListeners: Array<(data: string) => void> = [];
		const exitListeners: Array<
			(event: { exitCode: number; signal?: number }) => void
		> = [];
		const bufferedChunks: string[] = [];
		const decoder = new TextDecoder("utf-8");
		let exited = false;
		let terminalClosed = false;
		let exitResult: { exitCode: number } | null = null;
		let forceKillTimer: ReturnType<typeof setTimeout> | null = null;

		const clearForceKillTimer = () => {
			if (forceKillTimer) {
				clearTimeout(forceKillTimer);
				forceKillTimer = null;
			}
		};

		const closeTerminal = () => {
			if (terminalClosed) return;
			terminalClosed = true;
			try {
				proc.terminal?.close();
			} catch {
				// Ignore already-closed PTY.
			}
		};

		const emitData = (chunk: string) => {
			if (!chunk) return;
			if (dataListeners.length === 0) {
				bufferedChunks.push(chunk);
				return;
			}
			for (const listener of dataListeners) {
				listener(chunk);
			}
		};

		const env: Record<string, string | undefined> = {
			...(options.env ?? process.env),
			TERM:
				options.name ??
				options.env?.TERM ??
				process.env.TERM ??
				"xterm-256color",
		};

		const proc = bunSpawn([command, ...args], {
			cwd: options.cwd,
			env,
			terminal: {
				cols,
				rows,
				data(_terminal, chunk) {
					emitData(decoder.decode(chunk, { stream: true }));
				},
			},
		});

		void proc.exited
			.then((exitCode) => {
				const tail = decoder.decode();
				if (tail) emitData(tail);
				exited = true;
				clearForceKillTimer();
				closeTerminal();
				exitResult = { exitCode: typeof exitCode === "number" ? exitCode : 0 };
				for (const listener of exitListeners) {
					listener(exitResult);
				}
			})
			.catch(() => {
				exited = true;
				clearForceKillTimer();
				closeTerminal();
				exitResult = { exitCode: 1 };
				for (const listener of exitListeners) {
					listener(exitResult);
				}
			});

		return {
			onData(listener) {
				dataListeners.push(listener);
				if (bufferedChunks.length > 0) {
					const pending = bufferedChunks.splice(0, bufferedChunks.length);
					for (const chunk of pending) {
						listener(chunk);
					}
				}
			},
			onExit(listener) {
				if (exited && exitResult) {
					listener(exitResult);
					return;
				}
				exitListeners.push(listener);
			},
			write(data) {
				if (exited || terminalClosed) return;
				try {
					proc.terminal?.write(data);
				} catch {
					// Terminal may already be closing.
				}
			},
			resize(nextCols, nextRows) {
				if (exited || terminalClosed) return;
				try {
					proc.terminal?.resize(nextCols, nextRows);
				} catch {
					// Terminal may already be closing.
				}
			},
			kill(signal) {
				closeTerminal();
				if (exited) return;
				try {
					proc.kill(signal);
				} catch {
					// Ignore already-exited subprocess.
				}
				if (signal !== "SIGKILL" && !forceKillTimer) {
					forceKillTimer = setTimeout(() => {
						forceKillTimer = null;
						if (exited) return;
						try {
							proc.kill("SIGKILL");
						} catch {
							// Ignore already-exited subprocess.
						}
					}, 2000);
					forceKillTimer.unref?.();
				}
			},
		};
	}

	// Node.js fallback (dev/test environments without Bun).
	const nodeRequire = createRequire(import.meta.url);
	const pkg = "node-pty";
	const nodePty = nodeRequire(pkg) as {
		spawn: (
			file: string,
			args: string[],
			opts: PtyOptions & { encoding?: string },
		) => PtyProcess;
	};
	return nodePty.spawn(command, args, {
		...options,
		cols,
		rows,
	});
};
