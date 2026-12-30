const pause = milliseconds => new Promise(resolve => setTimeout(resolve, milliseconds));

/**
 * Keep checking a sleeping server until it answers or time runs out.
 * `check` must reject while the server is unavailable.
 */
export async function waitForApi(check, { timeoutMs = 120_000, delayMs = 3_000, sleep = pause, now = Date.now } = {}) {
  const deadline = now() + timeoutMs;
  for (;;) {
    try {
      return await check();
    } catch (error) {
      if (now() + delayMs >= deadline) throw error;
      await sleep(delayMs);
    }
  }
}
