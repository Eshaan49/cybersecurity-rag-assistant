import assert from "node:assert/strict";
import test from "node:test";
import { waitForApi } from "../src/lib/wait-for-api.mjs";

function fakeClock() {
  let time = 0;
  return { now: () => time, sleep: async milliseconds => { time += milliseconds; } };
}

test("keeps trying until the server wakes up", async () => {
  let calls = 0;
  const result = await waitForApi(async () => {
    if (++calls < 4) throw new Error("asleep");
    return "ready";
  }, fakeClock());
  assert.equal(result, "ready");
  assert.equal(calls, 4);
});

test("gives up with the last error when time runs out", async () => {
  let calls = 0;
  await assert.rejects(
    waitForApi(async () => { calls++; throw new Error("down"); }, { ...fakeClock(), timeoutMs: 10_000, delayMs: 3_000 }),
    /down/);
  assert.equal(calls, 4);
});
