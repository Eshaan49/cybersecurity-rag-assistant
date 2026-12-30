export type WaitOptions = {
  timeoutMs?: number;
  delayMs?: number;
  sleep?: (milliseconds: number) => Promise<unknown>;
  now?: () => number;
};
export function waitForApi<T>(check: () => Promise<T>, options?: WaitOptions): Promise<T>;
