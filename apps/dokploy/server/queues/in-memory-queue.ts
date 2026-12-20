import type { DeploymentJob } from "./queue-types";

/**
 * In-memory deployment queue for self-hosted instances.
 *
 * Replaces BullMQ/Redis for deployments. The model is per-group FIFO with a
 * configurable concurrency per partition (server):
 *
 * - Jobs are partitioned by `serverId` (the local web server uses the
 *   `LOCAL_PARTITION` key). Each partition runs up to `concurrency` jobs at
 *   the same time, so two different applications can build concurrently.
 * - Within a partition, jobs that belong to the same group (same application
 *   or compose) never run in parallel — they are serialized FIFO. This avoids
 *   two builds of the same service stepping on each other (same code dir,
 *   same container name, etc).
 *
 * The concurrency is resolved lazily per partition through `resolveConcurrency`
 * so it can be gated by the enterprise license at run time (a non-licensed
 * instance always resolves to 1).
 *
 * The public surface (`add`, `getJobs`, `close`, `on`) mirrors the subset of
 * BullMQ used by the routers so it can be a drop-in replacement.
 */

export const LOCAL_PARTITION = "__local__";

export type JobState = "waiting" | "active";

export interface InMemoryJob {
	id: string;
	name: string;
	data: DeploymentJob;
	timestamp: number;
	processedOn?: number;
	finishedOn?: number;
	failedReason?: string;
	getState: () => Promise<JobState>;
	remove: () => Promise<void>;
}

type Processor = (job: InMemoryJob) => Promise<void>;

/** Resolve the partition key (serverId) a job belongs to. */
export const getPartition = (data: DeploymentJob): string =>
	data.serverId ?? LOCAL_PARTITION;

/** Resolve the FIFO group a job belongs to (the service being deployed). */
export const getGroup = (data: DeploymentJob): string => {
	if (data.applicationType === "compose") {
		return `compose:${data.composeId}`;
	}
	return `application:${data.applicationId}`;
};

interface InternalJob {
	id: string;
	name: string;
	data: DeploymentJob;
	timestamp: number;
	processedOn?: number;
	finishedOn?: number;
	failedReason?: string;
	state: JobState;
	partition: string;
	group: string;
}

interface Partition {
	waiting: InternalJob[];
	/** Groups currently running in this partition. */
	activeGroups: Set<string>;
	active: InternalJob[];
}

export interface InMemoryQueueOptions {
	/**
	 * Returns the max number of jobs that may run in parallel for a given
	 * partition. Called on every scheduling tick so license/config changes are
	 * picked up without restarting the queue. Must return a value >= 1.
	 */
	resolveConcurrency: (partition: string) => Promise<number> | number;
	/** Monotonic clock; injectable for tests. Defaults to Date.now. */
	now?: () => number;
}

export class InMemoryQueue {
	private partitions = new Map<string, Partition>();
	private drainingPartitions = new Set<string>();
	private pendingDrains = new Set<string>();
	private activeDoneWaiters: Array<() => void> = [];
	private processor: Processor | null = null;
	private state: "idle" | "running" | "draining" | "closed" = "idle";
	private seq = 0;
	private readonly resolveConcurrency: InMemoryQueueOptions["resolveConcurrency"];
	private readonly now: () => number;

	constructor(options: InMemoryQueueOptions) {
		this.resolveConcurrency = options.resolveConcurrency;
		this.now = options.now ?? (() => Date.now());
	}

	private getPartitionState(key: string): Partition {
		let partition = this.partitions.get(key);
		if (!partition) {
			partition = { waiting: [], activeGroups: new Set(), active: [] };
			this.partitions.set(key, partition);
		}
		return partition;
	}

	private pruneIfEmpty(key: string) {
		const partition = this.partitions.get(key);
		if (
			partition &&
			partition.waiting.length === 0 &&
			partition.active.length === 0
		) {
			this.partitions.delete(key);
		}
	}

	private hasActiveJobs(): boolean {
		for (const partition of this.partitions.values()) {
			if (partition.active.length > 0) return true;
		}
		return false;
	}

	private notifyIfDrained() {
		if (!this.hasActiveJobs() && this.activeDoneWaiters.length > 0) {
			const waiters = this.activeDoneWaiters.splice(0);
			for (const resolve of waiters) resolve();
		}
	}

	/**
	 * Register the worker that processes each job. Registering a processor also
	 * starts the queue: in dev (tsx/Next) the module that calls `run()` and the
	 * module that calls `add()` can resolve to different instances, so we must
	 * not depend on a separate `run()` call to flip `running` on.
	 */
	process(processor: Processor) {
		this.processor = processor;
		if (this.state === "idle") {
			this.state = "running";
		}
		this.scheduleAll();
	}

	run() {
		if (this.state !== "draining" && this.state !== "closed") {
			this.state = "running";
			this.scheduleAll();
		}
		return Promise.resolve();
	}

	async add(data: DeploymentJob): Promise<{ id: string }> {
		if (this.state === "draining" || this.state === "closed") {
			throw new Error("Deployment queue is shutting down");
		}
		const id = `job-${++this.seq}`;
		const partitionKey = getPartition(data);
		const job: InternalJob = {
			id,
			name: "deployments",
			data,
			timestamp: this.now(),
			state: "waiting",
			partition: partitionKey,
			group: getGroup(data),
		};
		this.getPartitionState(partitionKey).waiting.push(job);
		this.schedulePartition(partitionKey);
		return { id };
	}

	private toPublic(job: InternalJob): InMemoryJob {
		return {
			id: job.id,
			name: job.name,
			data: job.data,
			timestamp: job.timestamp,
			processedOn: job.processedOn,
			finishedOn: job.finishedOn,
			getState: () => Promise.resolve(job.state),
			remove: () => this.remove(job.id),
		};
	}

	/** Snapshot of jobs in the requested states (defaults to waiting + active). */
	getJobs(states?: JobState[]): Promise<InMemoryJob[]> {
		const wantWaiting = !states || states.includes("waiting");
		const wantActive = !states || states.includes("active");
		const jobs: InMemoryJob[] = [];
		for (const partition of this.partitions.values()) {
			if (wantWaiting) {
				jobs.push(...partition.waiting.map((job) => this.toPublic(job)));
			}
			if (wantActive) {
				jobs.push(...partition.active.map((job) => this.toPublic(job)));
			}
		}
		return Promise.resolve(jobs);
	}

	/** Remove a single waiting job by id. Active jobs cannot be removed. */
	remove(id: string): Promise<void> {
		for (const [key, partition] of this.partitions.entries()) {
			const before = partition.waiting.length;
			partition.waiting = partition.waiting.filter((job) => job.id !== id);
			if (partition.waiting.length !== before) {
				this.pruneIfEmpty(key);
				break;
			}
		}
		return Promise.resolve();
	}

	/** Remove waiting jobs matching a predicate. Active jobs are not affected. */
	removeWaiting(predicate: (data: DeploymentJob) => boolean): number {
		let removed = 0;
		for (const [key, partition] of this.partitions.entries()) {
			partition.waiting = partition.waiting.filter((job) => {
				const match = predicate(job.data);
				if (match) removed++;
				return !match;
			});
			this.pruneIfEmpty(key);
		}
		return removed;
	}

	/** Drop every waiting job across all partitions. */
	clearWaiting(): number {
		let removed = 0;
		for (const [key, partition] of this.partitions.entries()) {
			removed += partition.waiting.length;
			partition.waiting = [];
			this.pruneIfEmpty(key);
		}
		return removed;
	}

	on() {
		// No-op: kept for BullMQ API compatibility (error events, etc).
	}

	/**
	 * Stops starting any new jobs and waits up to `timeoutMs` for currently
	 * active jobs to finish before marking the queue closed.
	 */
	async close(timeoutMs = 15_000): Promise<void> {
		if (this.state === "closed") return;
		this.state = "draining";
		this.pendingDrains.clear();
		if (this.hasActiveJobs() && timeoutMs > 0) {
			await new Promise<void>((resolve) => {
				let done = false;
				const finish = () => {
					if (done) return;
					done = true;
					clearTimeout(timer);
					resolve();
				};
				const timer = setTimeout(finish, timeoutMs);
				timer.unref?.();
				this.activeDoneWaiters.push(finish);
			});
		}
		this.state = "closed";
	}

	private scheduleAll() {
		if (this.state !== "running" || !this.processor) return;
		for (const [key, partition] of this.partitions.entries()) {
			if (partition.waiting.length > 0) {
				this.schedulePartition(key);
			}
		}
	}

	private schedulePartition(key: string) {
		if (this.state !== "running" || !this.processor) return;
		const partition = this.partitions.get(key);
		if (!partition || partition.waiting.length === 0) return;
		if (this.drainingPartitions.has(key)) {
			this.pendingDrains.add(key);
			return;
		}
		void this.drainPartition(key);
	}

	private async drainPartition(key: string) {
		if (this.state !== "running" || !this.processor) return;
		const partition = this.partitions.get(key);
		if (!partition || partition.waiting.length === 0) {
			this.pruneIfEmpty(key);
			return;
		}
		if (this.drainingPartitions.has(key)) {
			this.pendingDrains.add(key);
			return;
		}
		this.drainingPartitions.add(key);
		try {
			const concurrency = Math.max(1, await this.resolveConcurrency(key));
			// Re-verify queue state after awaiting concurrency so close() prevents post-close starts.
			if (this.state !== "running" || !this.processor) return;

			while (partition.active.length < concurrency) {
				// First waiting job whose group is not already running.
				const index = partition.waiting.findIndex(
					(job) => !partition.activeGroups.has(job.group),
				);
				if (index === -1) break;

				const job = partition.waiting.splice(index, 1)[0];
				if (!job) break;
				job.state = "active";
				job.processedOn = this.now();
				partition.activeGroups.add(job.group);
				partition.active.push(job);

				void this.runJob(job);
			}
		} finally {
			this.drainingPartitions.delete(key);
			this.pruneIfEmpty(key);
			if (this.pendingDrains.delete(key) && this.state === "running") {
				this.schedulePartition(key);
			}
		}
	}

	private async runJob(job: InternalJob) {
		try {
			await this.processor?.(this.toPublic(job));
		} catch (error) {
			job.failedReason = error instanceof Error ? error.message : String(error);
			console.error("In-memory deployment job failed", error);
		} finally {
			job.finishedOn = this.now();
			const partition = this.partitions.get(job.partition);
			if (partition) {
				partition.active = partition.active.filter((j) => j.id !== job.id);
				partition.activeGroups.delete(job.group);
			}
			this.pruneIfEmpty(job.partition);
			this.notifyIfDrained();
			// Only drain more jobs if the queue is still running (never after close()).
			if (this.state === "running") {
				this.schedulePartition(job.partition);
			}
		}
	}
}
