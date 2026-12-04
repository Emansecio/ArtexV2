import {
  buildTaskGroups,
  parseCollapsedGroupKeys,
  taskGroupKey,
  toggleCollapsedGroupKey,
  UNCATEGORIZED_GROUP_KEY,
} from "./task-groups.ts";
import assert from "node:assert/strict";
import test from "node:test";

test("buildTaskGroups groups tasks preserving internal order and aggregates running/findings", () => {
  const categories = [
    { id: 1, name: "HackerOne" },
    { id: 2, name: "Empresa X" },
  ];
  const tasks = [
    {
      id: "10",
      category_id: 1,
      category_name: "HackerOne",
      status: "running",
      findings: { critical: 1, high: 2, medium: 0, low: 0 },
    },
    {
      id: "9",
      category_id: undefined,
      category_name: "",
      status: "paused",
      findings: { critical: 0, high: 1, medium: 1, low: 0 },
    },
    {
      id: "8",
      category_id: 1,
      category_name: "HackerOne",
      status: "done",
      findings: { critical: 0, high: 3, medium: 2, low: 1 },
    },
  ];

  const groups = buildTaskGroups(tasks, categories, {
    includeEmptyGroups: true,
    selectedCategoryFilter: "all",
  });

  assert.deepEqual(
    groups.map((g) => g.key),
    ["cat:1", "cat:2", UNCATEGORIZED_GROUP_KEY],
  );
  assert.deepEqual(
    groups[0].tasks.map((t) => t.id),
    ["10", "8"],
  );
  assert.equal(groups[0].runningCount, 1);
  assert.deepEqual(groups[0].findings, { critical: 1, high: 5, medium: 2, low: 1 });
  assert.deepEqual(groups[1].tasks, []);
  assert.deepEqual(
    groups[2].tasks.map((t) => t.id),
    ["9"],
  );
});

test("buildTaskGroups hides empty groups during search/status filters unless targeted directly", () => {
  const categories = [
    { id: 1, name: "HackerOne" },
    { id: 2, name: "Vazio" },
  ];
  const tasks = [{ id: "10", category_id: 1, category_name: "HackerOne", status: "done" }];

  const filtered = buildTaskGroups(tasks, categories, {
    includeEmptyGroups: false,
    selectedCategoryFilter: "all",
  });
  assert.deepEqual(
    filtered.map((g) => g.key),
    ["cat:1"],
  );

  const targeted = buildTaskGroups([], categories, {
    includeEmptyGroups: false,
    selectedCategoryFilter: "2",
  });
  assert.deepEqual(
    targeted.map((g) => g.key),
    ["cat:2"],
  );

  // Orphan categories (present on a task before categories finish loading) must still respect selectedCategoryFilter.
  const orphanFiltered = buildTaskGroups(
    [{ id: "11", category_id: 99, category_name: "Orphan", status: "done" }],
    categories,
    { includeEmptyGroups: false, selectedCategoryFilter: UNCATEGORIZED_GROUP_KEY },
  );
  assert.deepEqual(orphanFiltered, []);
});

test("parseCollapsedGroupKeys and toggleCollapsedGroupKey handle invalid storage safely and immutably", () => {
  assert.deepEqual([...parseCollapsedGroupKeys(null)], []);
  assert.deepEqual([...parseCollapsedGroupKeys("not-json")], []);
  assert.deepEqual([...parseCollapsedGroupKeys('{"bad":true}')], []);
  assert.deepEqual([...parseCollapsedGroupKeys('["cat:1", 42, "", "uncategorized"]')], ["cat:1", "uncategorized"]);

  const initial = new Set([taskGroupKey(1)]);
  const added = toggleCollapsedGroupKey(initial, UNCATEGORIZED_GROUP_KEY);
  assert.deepEqual([...initial], ["cat:1"]);
  assert.deepEqual([...added], ["cat:1", "uncategorized"]);
  const removed = toggleCollapsedGroupKey(added, "cat:1");
  assert.deepEqual([...removed], ["uncategorized"]);
});
