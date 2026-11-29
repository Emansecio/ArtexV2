import assert from "node:assert/strict";
import test from "node:test";
import { MAX_TASK_WORKERS, parseTaskMaxWorkersInput } from "./task-workers.ts";

test("parseTaskMaxWorkersInput treats empty or whitespace as 0 (global default)", () => {
  assert.deepEqual(parseTaskMaxWorkersInput(""), { ok: true, value: 0 });
  assert.deepEqual(parseTaskMaxWorkersInput("   \t "), { ok: true, value: 0 });
});

test("parseTaskMaxWorkersInput accepts positive 32-bit integers", () => {
  assert.deepEqual(parseTaskMaxWorkersInput("1"), { ok: true, value: 1 });
  assert.deepEqual(parseTaskMaxWorkersInput(" 16 "), { ok: true, value: 16 });
  assert.deepEqual(parseTaskMaxWorkersInput(String(MAX_TASK_WORKERS)), { ok: true, value: MAX_TASK_WORKERS });
});

test("parseTaskMaxWorkersInput rejects zero, negatives, decimals, malformed numeric chars, and >int32", () => {
  for (const invalid of [
    "0",
    "00",
    "-",
    "+",
    "e",
    "-1",
    "+3",
    "1e5",
    "1e20",
    "2.5",
    "2,5",
    "abc",
    "3000000000",
    String(MAX_TASK_WORKERS + 1),
    "999999999999999999999",
  ]) {
    assert.deepEqual(parseTaskMaxWorkersInput(invalid), { ok: false }, `expected ${JSON.stringify(invalid)} to fail`);
  }
});
