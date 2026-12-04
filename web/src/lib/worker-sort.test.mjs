import { parseWorkerNumber, sortWorkerSessions, toggleWorkerSortDirection } from "./worker-sort.ts";
import assert from "node:assert/strict";
import test from "node:test";

test("parseWorkerNumber extracts integer intent_id with optional # prefix and rejects malformed values", () => {
  assert.equal(parseWorkerNumber({ id: "7419", intent_id: "7419" }), 7419);
  assert.equal(parseWorkerNumber({ id: "w1", intent_id: "#42" }), 42);
  assert.equal(parseWorkerNumber({ id: "105", intent_id: undefined }), 105);
  assert.equal(parseWorkerNumber({ id: "custom-worker", intent_id: "" }), null);
  assert.equal(parseWorkerNumber({ id: "custom-worker", intent_id: "abc" }), null);
});

test("sortWorkerSessions sorts numerically in asc and desc order without mutating input", () => {
  const input = [
    { id: "10", intent_id: "10" },
    { id: "2", intent_id: "2" },
    { id: "7419", intent_id: "7419" },
    { id: "9", intent_id: "9" },
  ];
  const snapshot = input.map((s) => s.id);

  assert.deepEqual(
    sortWorkerSessions(input, "asc").map((s) => s.intent_id),
    ["2", "9", "10", "7419"],
  );
  assert.deepEqual(
    sortWorkerSessions(input, "desc").map((s) => s.intent_id),
    ["7419", "10", "9", "2"],
  );
  assert.deepEqual(
    input.map((s) => s.id),
    snapshot,
  );
});

test("sortWorkerSessions places non-numeric sessions last and breaks ties deterministically", () => {
  const input = [
    { id: "z-worker", intent_id: "" },
    { id: "3", intent_id: "3" },
    { id: "a-worker", intent_id: undefined },
    { id: "1", intent_id: "1" },
  ];

  assert.deepEqual(
    sortWorkerSessions(input, "asc").map((s) => s.id),
    ["1", "3", "a-worker", "z-worker"],
  );
  assert.deepEqual(
    sortWorkerSessions(input, "desc").map((s) => s.id),
    ["3", "1", "z-worker", "a-worker"],
  );
});

test("toggleWorkerSortDirection alternates between desc and asc", () => {
  assert.equal(toggleWorkerSortDirection("desc"), "asc");
  assert.equal(toggleWorkerSortDirection("asc"), "desc");
});
