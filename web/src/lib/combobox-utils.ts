export interface ComboboxNavItem {
  disabled?: boolean;
}

/**
 * Unwraps either a direct DOM element or a React ref object into an element or undefined.
 */
export function resolvePortalContainer<T>(container?: T | { current: T | null } | null): T | undefined {
  if (container && typeof container === "object" && "current" in container) {
    return container.current ?? undefined;
  }
  return container ?? undefined;
}

/**
 * Compares two combobox items for equality, using `itemToStringValue` for object values.
 */
export function comboboxItemsEqual<Value>(a: Value, b: Value, itemToStringValue?: (item: Value) => string): boolean {
  if (Object.is(a, b)) return true;
  if (a !== null && b !== null && typeof a === "object" && typeof b === "object" && itemToStringValue) {
    return itemToStringValue(a) === itemToStringValue(b);
  }
  return false;
}

/**
 * Resolves the human-readable label for a combobox item.
 */
export function getComboboxItemLabel<Value>(
  item: Value | null | undefined,
  itemToStringLabel?: (item: Value) => string,
  itemToStringValue?: (item: Value) => string,
): string {
  if (item == null) return "";
  if (itemToStringLabel) return itemToStringLabel(item);
  if (typeof item === "string" || typeof item === "number") return String(item);
  if (itemToStringValue) return itemToStringValue(item);
  return String(item);
}

/**
 * Resolves the text used to match an item against the search query.
 */
export function getComboboxItemSearchText<Value>(
  item: Value,
  itemToStringLabel?: (item: Value) => string,
  itemToStringValue?: (item: Value) => string,
): string {
  if (item == null) return "";
  if (itemToStringLabel) return itemToStringLabel(item);
  if (itemToStringValue) return itemToStringValue(item);
  return String(item);
}

/**
 * Returns an empty filter query in single-select mode when `inputValue` equals the
 * currently selected item's label, so opening a populated picker shows all options.
 */
export function getEffectiveFilterQuery<Value>(params: {
  inputValue: string;
  multiple: boolean;
  selectedValue: Value | Value[] | null | undefined;
  itemToStringLabel?: (item: Value) => string;
  itemToStringValue?: (item: Value) => string;
}): string {
  const { inputValue, multiple, selectedValue, itemToStringLabel, itemToStringValue } = params;
  if (!multiple && selectedValue != null && !Array.isArray(selectedValue)) {
    const selectedLabel = getComboboxItemLabel(selectedValue, itemToStringLabel, itemToStringValue);
    if (inputValue === selectedLabel) {
      return "";
    }
  }
  return inputValue;
}

/**
 * Filters combobox items against the current input query.
 */
export function filterComboboxItems<Value>(params: {
  items: readonly Value[];
  inputValue: string;
  multiple: boolean;
  selectedValue: Value | Value[] | null | undefined;
  itemToStringLabel?: (item: Value) => string;
  itemToStringValue?: (item: Value) => string;
  filter?: ((item: Value, query: string) => boolean) | null;
}): Value[] {
  const { items, inputValue, multiple, selectedValue, itemToStringLabel, itemToStringValue, filter } = params;
  if (filter === null) {
    return [...items];
  }
  const effectiveQuery = getEffectiveFilterQuery({
    inputValue,
    multiple,
    selectedValue,
    itemToStringLabel,
    itemToStringValue,
  });
  const trimmed = effectiveQuery.trim();
  if (!trimmed) {
    return [...items];
  }
  if (filter) {
    return items.filter((item) => filter(item, effectiveQuery));
  }
  const lower = trimmed.toLowerCase();
  return items.filter((item) =>
    getComboboxItemSearchText(item, itemToStringLabel, itemToStringValue).toLowerCase().includes(lower),
  );
}

/**
 * Checks whether an item is currently selected in single-select or multi-select mode.
 */
export function isComboboxItemSelected<Value>(
  item: Value,
  selectedValue: Value | Value[] | null | undefined,
  multiple: boolean,
  itemToStringValue?: (item: Value) => string,
): boolean {
  if (multiple) {
    if (!Array.isArray(selectedValue)) return false;
    return selectedValue.some((entry) => comboboxItemsEqual(entry, item, itemToStringValue));
  }
  if (selectedValue == null || Array.isArray(selectedValue)) return false;
  return comboboxItemsEqual(selectedValue, item, itemToStringValue);
}

/**
 * Computes the next selection value when an item is activated.
 */
export function toggleComboboxSelection<Value>(params: {
  item: Value;
  selectedValue: Value | Value[] | null | undefined;
  multiple: boolean;
  itemToStringValue?: (item: Value) => string;
}): Value[] | Value {
  const { item, selectedValue, multiple, itemToStringValue } = params;
  if (!multiple) {
    return item;
  }
  const current = Array.isArray(selectedValue) ? selectedValue : [];
  const exists = current.some((entry) => comboboxItemsEqual(entry, item, itemToStringValue));
  if (exists) {
    return current.filter((entry) => !comboboxItemsEqual(entry, item, itemToStringValue));
  }
  return [...current, item];
}

/**
 * Removes the selected item at `index` from a multi-select value array.
 */
export function removeSelectedItemAtIndex<Value>(selectedValue: readonly Value[], index: number): Value[] {
  if (index < 0 || index >= selectedValue.length) {
    return [...selectedValue];
  }
  return selectedValue.filter((_, i) => i !== index);
}

/**
 * Removes the last selected item from a multi-select value array.
 */
export function removeLastSelectedItem<Value>(selectedValue: readonly Value[]): Value[] {
  if (selectedValue.length === 0) {
    return [];
  }
  return selectedValue.slice(0, -1);
}

/**
 * Returns true when either a selection or typed input exists to be cleared.
 */
export function hasComboboxClearableValue<Value>(params: {
  selectedValue: Value | Value[] | null | undefined;
  inputValue: string;
  multiple: boolean;
}): boolean {
  const { selectedValue, inputValue, multiple } = params;
  if (inputValue.length > 0) return true;
  if (multiple) {
    return Array.isArray(selectedValue) && selectedValue.length > 0;
  }
  return selectedValue != null;
}

/**
 * Returns the index of the first enabled item, or -1 if none exist.
 */
export function findFirstEnabledIndex(items: readonly ComboboxNavItem[]): number {
  for (let i = 0; i < items.length; i++) {
    if (!items[i]?.disabled) return i;
  }
  return -1;
}

/**
 * Returns the index of the last enabled item, or -1 if none exist.
 */
export function findLastEnabledIndex(items: readonly ComboboxNavItem[]): number {
  for (let i = items.length - 1; i >= 0; i--) {
    if (!items[i]?.disabled) return i;
  }
  return -1;
}

/**
 * Finds the next enabled item index moving forward (`1`) or backward (`-1`), skipping disabled items.
 */
export function findNextEnabledIndex(
  items: readonly ComboboxNavItem[],
  currentIndex: number,
  direction: 1 | -1,
  loop = true,
): number {
  const len = items.length;
  if (len === 0) return -1;
  if (currentIndex < 0 || currentIndex >= len) {
    return direction === 1 ? findFirstEnabledIndex(items) : findLastEnabledIndex(items);
  }
  if (!loop) {
    for (let idx = currentIndex + direction; idx >= 0 && idx < len; idx += direction) {
      if (!items[idx]?.disabled) return idx;
    }
    return -1;
  }
  for (let step = 1; step <= len; step++) {
    const idx = (currentIndex + direction * step + len * step) % len;
    if (!items[idx]?.disabled) return idx;
  }
  return -1;
}

/**
 * Returns true only when pressing Enter should activate the currently highlighted option.
 */
export function canSelectHighlightedOnEnter(params: {
  open: boolean;
  items: readonly ComboboxNavItem[];
  highlightedIndex: number;
}): boolean {
  const { open, items, highlightedIndex } = params;
  if (!open || items.length === 0) return false;
  if (highlightedIndex < 0 || highlightedIndex >= items.length) return false;
  return !items[highlightedIndex]?.disabled;
}
