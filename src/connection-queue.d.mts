export interface BoundedConnectionQueueOptions<T> {
  maxRunning: number;
  maxQueued: number;
  timeoutMs: number;
  start: (value: T) => void | Promise<void>;
  onTimeout: (value: T) => void;
  onStartError?: (value: T, error: unknown) => void;
}

export declare class BoundedConnectionQueue<T> {
  constructor(options: BoundedConnectionQueueOptions<T>);
  readonly queuedCount: number;
  readonly runningCount: number;
  enqueue(value: T): boolean;
  cancel(value: T): boolean;
  close(): void;
}

export declare function countUniqueStreamIds<T>(activeIds: Iterable<T>, pendingIds: Iterable<T>): number;
