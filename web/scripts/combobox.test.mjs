import {
  canSelectHighlightedOnEnter,
  comboboxItemsEqual,
  filterComboboxItems,
  findFirstEnabledIndex,
  findLastEnabledIndex,
  findNextEnabledIndex,
  getComboboxItemLabel,
  getComboboxItemSearchText,
  getEffectiveFilterQuery,
  hasComboboxClearableValue,
  isComboboxItemSelected,
  removeLastSelectedItem,
  removeSelectedItemAtIndex,
  resolvePortalContainer,
  toggleComboboxSelection,
} from "../src/lib/combobox-utils.ts";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";

const webDir = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");

test("resolvePortalContainer unwraps RefObject, direct elements, and nullish values", () => {
  const el = { nodeType: 1, id: "dialog-portal" };
  assert.equal(resolvePortalContainer(undefined), undefined);
  assert.equal(resolvePortalContainer(null), undefined);
  assert.equal(resolvePortalContainer(el), el);
  assert.equal(resolvePortalContainer({ current: null }), undefined);
  assert.equal(resolvePortalContainer({ current: el }), el);
});

test("comboboxItemsEqual handles primitives and object values with itemToStringValue", () => {
  assert.equal(comboboxItemsEqual("a", "a"), true);
  assert.equal(comboboxItemsEqual("a", "b"), false);
  assert.equal(comboboxItemsEqual(42, 42), true);
  assert.equal(comboboxItemsEqual(42, 7), false);

  const t1 = { id: 10, name: "Recon" };
  const t1Clone = { id: 10, name: "Recon" };
  const t2 = { id: 20, name: "Audit" };
  const byId = (t) => String(t.id);

  assert.equal(comboboxItemsEqual(t1, t1), true);
  assert.equal(comboboxItemsEqual(t1, t1Clone), false);
  assert.equal(comboboxItemsEqual(t1, t1Clone, byId), true);
  assert.equal(comboboxItemsEqual(t1, t2, byId), false);
});

test("label and search text resolution honors itemToStringLabel before itemToStringValue", () => {
  const template = { id: 7, name: "Full Recon" };
  const toLabel = (t) => t.name;
  const toValue = (t) => String(t.id);

  assert.equal(getComboboxItemLabel(null, toLabel, toValue), "");
  assert.equal(getComboboxItemLabel(undefined, toLabel, toValue), "");
  assert.equal(getComboboxItemLabel("task-1"), "task-1");
  assert.equal(getComboboxItemLabel(99), "99");
  assert.equal(getComboboxItemLabel(template, toLabel, toValue), "Full Recon");
  assert.equal(getComboboxItemLabel(template, undefined, toValue), "7");

  assert.equal(getComboboxItemSearchText(template, toLabel, toValue), "Full Recon");
  assert.equal(
    getComboboxItemSearchText("42", undefined, (id) => `${id} sqli api`),
    "42 sqli api",
  );
});

test("getEffectiveFilterQuery shows all options when single-select input matches selected label", () => {
  const templates = [
    { id: 1, name: "Web Scan" },
    { id: 2, name: "API Audit" },
  ];
  const toLabel = (t) => t.name;
  const toValue = (t) => String(t.id);

  assert.equal(
    getEffectiveFilterQuery({
      inputValue: "Web Scan",
      multiple: false,
      selectedValue: templates[0],
      itemToStringLabel: toLabel,
      itemToStringValue: toValue,
    }),
    "",
  );

  assert.equal(
    getEffectiveFilterQuery({
      inputValue: "API",
      multiple: false,
      selectedValue: templates[0],
      itemToStringLabel: toLabel,
      itemToStringValue: toValue,
    }),
    "API",
  );

  // In multi-select, inputValue is always preserved as a filter query.
  assert.equal(
    getEffectiveFilterQuery({
      inputValue: "Web Scan",
      multiple: true,
      selectedValue: ["Web Scan"],
    }),
    "Web Scan",
  );
});

test("filterComboboxItems supports SourceTaskPicker, TaskLLMProfileChain, CategoryPicker, and TaskTemplateControls", () => {
  // 1) SourceTaskPicker: string[] IDs with rich itemToStringValue
  const tasks = new Map([
    ["101", { id: "101", description: "Crawl portal", goal: "Map endpoints" }],
    ["102", { id: "102", description: "Fuzz auth", goal: "Find bypass" }],
  ]);
  const filteredTasks = filterComboboxItems({
    items: ["101", "102"],
    inputValue: "  BYPASS ",
    multiple: true,
    selectedValue: ["101"],
    itemToStringValue: (id) => {
      const item = tasks.get(id);
      return item ? `${item.id} ${item.description} ${item.goal}` : id;
    },
  });
  assert.deepEqual(filteredTasks, ["102"]);

  // 2) TaskLLMProfileChain: number[] IDs
  const profiles = new Map([
    [1, "Primary claude-sonnet"],
    [2, "Backup gpt-4o"],
  ]);
  assert.deepEqual(
    filterComboboxItems({
      items: [1, 2],
      inputValue: "sonnet",
      multiple: true,
      selectedValue: [2],
      itemToStringValue: (id) => profiles.get(id) ?? String(id),
    }),
    [1],
  );

  // 3) CategoryPicker: empty on no match
  const cats = new Map([
    ["1", "Web"],
    ["2", "Mobile"],
  ]);
  assert.deepEqual(
    filterComboboxItems({
      items: ["1", "2"],
      inputValue: "Cloud",
      multiple: true,
      selectedValue: [],
      itemToStringValue: (id) => cats.get(id) ?? id,
    }),
    [],
  );

  // 4) TaskTemplateControls: object values with selected label bypass
  const templates = [
    { id: 1, name: "Web Scan" },
    { id: 2, name: "API Audit" },
  ];
  assert.deepEqual(
    filterComboboxItems({
      items: templates,
      inputValue: "Web Scan",
      multiple: false,
      selectedValue: templates[0],
      itemToStringLabel: (t) => t.name,
      itemToStringValue: (t) => String(t.id),
    }),
    templates,
  );
  assert.deepEqual(
    filterComboboxItems({
      items: templates,
      inputValue: "audit",
      multiple: false,
      selectedValue: templates[0],
      itemToStringLabel: (t) => t.name,
      itemToStringValue: (t) => String(t.id),
    }),
    [templates[1]],
  );

  // 5) filter: null disables filtering
  assert.deepEqual(
    filterComboboxItems({
      items: ["a", "b"],
      inputValue: "zzz",
      multiple: false,
      selectedValue: null,
      filter: null,
    }),
    ["a", "b"],
  );
});

test("selection, toggle, and chip removal helpers work for single and multi-select", () => {
  // Multi-select string[]
  let selected = [];
  selected = toggleComboboxSelection({ item: "10", selectedValue: selected, multiple: true });
  assert.deepEqual(selected, ["10"]);
  selected = toggleComboboxSelection({ item: "20", selectedValue: selected, multiple: true });
  assert.deepEqual(selected, ["10", "20"]);
  selected = toggleComboboxSelection({ item: "10", selectedValue: selected, multiple: true });
  assert.deepEqual(selected, ["20"]);

  // Multi-select number[]
  assert.deepEqual(toggleComboboxSelection({ item: 5, selectedValue: [3, 5], multiple: true }), [3]);
  assert.deepEqual(toggleComboboxSelection({ item: 7, selectedValue: [3, 5], multiple: true }), [3, 5, 7]);

  // Single-select object
  const a = { id: 1, name: "A" };
  const aCopy = { id: 1, name: "A" };
  const b = { id: 2, name: "B" };
  const byId = (x) => String(x.id);
  assert.equal(isComboboxItemSelected(aCopy, a, false, byId), true);
  assert.equal(isComboboxItemSelected(b, a, false, byId), false);
  assert.equal(toggleComboboxSelection({ item: b, selectedValue: a, multiple: false, itemToStringValue: byId }), b);

  // Chip removal by index and Backspace
  assert.deepEqual(removeSelectedItemAtIndex(["a", "b", "c"], 1), ["a", "c"]);
  assert.deepEqual(removeSelectedItemAtIndex(["a", "b"], 5), ["a", "b"]);
  assert.deepEqual(removeLastSelectedItem(["a", "b", "c"]), ["a", "b"]);
  assert.deepEqual(removeLastSelectedItem([]), []);

  // Clearable detection
  assert.equal(hasComboboxClearableValue({ selectedValue: null, inputValue: "", multiple: false }), false);
  assert.equal(hasComboboxClearableValue({ selectedValue: a, inputValue: "", multiple: false }), true);
  assert.equal(hasComboboxClearableValue({ selectedValue: null, inputValue: "x", multiple: false }), true);
  assert.equal(hasComboboxClearableValue({ selectedValue: [], inputValue: "", multiple: true }), false);
  assert.equal(hasComboboxClearableValue({ selectedValue: ["a"], inputValue: "", multiple: true }), true);
});

test("keyboard navigation skips disabled items and Enter respects open/empty/disabled guards", () => {
  const items = [{ disabled: true }, { disabled: false }, { disabled: true }, { disabled: false }];

  assert.equal(findFirstEnabledIndex(items), 1);
  assert.equal(findLastEnabledIndex(items), 3);
  assert.equal(findFirstEnabledIndex([{ disabled: true }]), -1);
  assert.equal(findLastEnabledIndex([]), -1);

  assert.equal(findNextEnabledIndex(items, -1, 1), 1);
  assert.equal(findNextEnabledIndex(items, -1, -1), 3);
  assert.equal(findNextEnabledIndex(items, 1, 1), 3);
  assert.equal(findNextEnabledIndex(items, 3, 1), 1);
  assert.equal(findNextEnabledIndex(items, 1, -1), 3);
  assert.equal(findNextEnabledIndex(items, 3, 1, false), -1);

  // Enter guards: only activate when open + non-empty + highlighted item is enabled
  assert.equal(canSelectHighlightedOnEnter({ open: false, items, highlightedIndex: 1 }), false);
  assert.equal(canSelectHighlightedOnEnter({ open: true, items: [], highlightedIndex: -1 }), false);
  assert.equal(canSelectHighlightedOnEnter({ open: true, items, highlightedIndex: 0 }), false);
  assert.equal(canSelectHighlightedOnEnter({ open: true, items, highlightedIndex: 1 }), true);
});

test("combobox.tsx migrates completely from @base-ui/react to radix-ui and preserves all exports", () => {
  const src = fs.readFileSync(path.join(webDir, "src/components/ui/combobox.tsx"), "utf8");

  assert.equal(src.includes("@base-ui/react"), false, "combobox.tsx must not import @base-ui/react");
  assert.ok(src.includes('from "radix-ui"'), "combobox.tsx must import from radix-ui");
  assert.ok(src.includes("PopoverPrimitive.Root"), "must use PopoverPrimitive.Root");
  assert.ok(src.includes("modal={false}"), "PopoverPrimitive.Root must set modal={false}");
  assert.ok(src.includes("PopoverPrimitive.Anchor"), "must use PopoverPrimitive.Anchor");
  assert.ok(src.includes("w-(--radix-popover-trigger-width)"), "must match anchor width via radix var");
  assert.ok(src.includes("onOpenAutoFocus"), "must prevent autofocus stealing on open");
  assert.ok(src.includes("onInteractOutside"), "must guard clicks inside anchor");
  assert.ok(src.includes("onEscapeKeyDown"), "must handle Escape without closing parent Dialog");
  assert.ok(src.includes("e.stopPropagation()"), "must stopPropagation on Escape");
  assert.ok(src.includes("group/combobox-content"), "must preserve group/combobox-content for ComboboxEmpty");
  assert.ok(src.includes("data-empty"), "must expose data-empty for ComboboxEmpty and ComboboxList");
  assert.ok(
    src.includes("useLayoutEffect") && src.includes("resolvePortalContainer(portalContainer)"),
    "ComboboxContent must resolve RefObject portalContainer in useLayoutEffect for reactCompiler safety",
  );

  const expectedExports = [
    "Combobox",
    "ComboboxInput",
    "ComboboxContent",
    "ComboboxList",
    "ComboboxItem",
    "ComboboxGroup",
    "ComboboxLabel",
    "ComboboxCollection",
    "ComboboxEmpty",
    "ComboboxSeparator",
    "ComboboxChips",
    "ComboboxChip",
    "ComboboxChipsInput",
    "ComboboxTrigger",
    "ComboboxValue",
    "useComboboxAnchor",
  ];
  for (const name of expectedExports) {
    assert.match(src, new RegExp(`\\b${name}\\b`), `missing export ${name}`);
  }
});
