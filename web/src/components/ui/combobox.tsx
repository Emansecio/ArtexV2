"use client"

import * as React from "react"
import { Popover as PopoverPrimitive } from "radix-ui"
import { CheckIcon, ChevronDownIcon, XIcon } from "lucide-react"

import { cn } from "@/lib/utils"
import { t } from "@/i18n"
import { Button } from "@/components/ui/button"
import {
  InputGroup,
  InputGroupAddon,
  InputGroupButton,
  InputGroupInput,
} from "@/components/ui/input-group"
import {
  canSelectHighlightedOnEnter,
  filterComboboxItems,
  findFirstEnabledIndex,
  findLastEnabledIndex,
  findNextEnabledIndex,
  getComboboxItemLabel,
  hasComboboxClearableValue,
  isComboboxItemSelected,
  removeLastSelectedItem,
  removeSelectedItemAtIndex,
  resolvePortalContainer,
  toggleComboboxSelection,
} from "@/lib/combobox-utils"

type ComboboxCloseReason = "select" | "dismiss" | "toggle" | "input"

export type ComboboxValueType<Value, Multiple extends boolean | undefined> =
  Multiple extends true ? Value[] : Value | null

interface RegisteredComboboxItem {
  id: string
  value: unknown
  disabled: boolean
  element: HTMLElement | null
}

interface ComboboxContextValue {
  open: boolean
  setOpen: (next: boolean, reason?: ComboboxCloseReason) => void
  inputValue: string
  setInputValue: (next: string) => void
  selectedValue: unknown
  multiple: boolean
  disabled: boolean
  readOnly: boolean
  items: readonly unknown[]
  filteredItems: readonly unknown[]
  hasItemsProp: boolean
  isEmpty: boolean
  itemToStringLabel?: (item: any) => string
  itemToStringValue?: (item: any) => string
  anchorRef: React.MutableRefObject<HTMLElement | null>
  inputRef: React.RefObject<HTMLInputElement | null>
  listRef: React.RefObject<HTMLDivElement | null>
  listId: string
  highlightedId: string | null
  setHighlightedId: React.Dispatch<React.SetStateAction<string | null>>
  hasChips: boolean
  setHasChips: React.Dispatch<React.SetStateAction<boolean>>
  registerItem: (item: RegisteredComboboxItem) => void
  unregisterItem: (id: string) => void
  selectItem: (item: unknown) => void
  removeAtIndex: (index: number) => void
  removeLastChip: () => void
  clearSelection: () => void
  handleInputKeyDown: (e: React.KeyboardEvent<HTMLInputElement>) => void
}

const ComboboxContext = React.createContext<ComboboxContextValue | null>(null)
const ComboboxChipIndexContext = React.createContext<number | null>(null)

function useComboboxContext(componentName: string): ComboboxContextValue {
  const ctx = React.useContext(ComboboxContext)
  if (!ctx) {
    throw new Error(`${componentName} must be used within <Combobox>`)
  }
  return ctx
}

function mergeRefs<T>(
  ...refs: Array<React.Ref<T> | undefined>
): React.RefCallback<T> {
  return (node) => {
    for (const ref of refs) {
      if (typeof ref === "function") {
        ref(node)
      } else if (ref && typeof ref === "object") {
        ;(ref as React.MutableRefObject<T | null>).current = node
      }
    }
  }
}

export interface ComboboxProps<
  Value = unknown,
  Multiple extends boolean | undefined = false,
> {
  children?: React.ReactNode
  items?: readonly Value[]
  filteredItems?: readonly Value[]
  multiple?: Multiple
  value?: ComboboxValueType<Value, Multiple>
  defaultValue?: ComboboxValueType<Value, Multiple>
  onValueChange?: (value: ComboboxValueType<Value, Multiple>) => void
  open?: boolean
  defaultOpen?: boolean
  onOpenChange?: (open: boolean) => void
  inputValue?: string
  defaultInputValue?: string
  onInputValueChange?: (value: string) => void
  itemToStringLabel?: (item: Value) => string
  itemToStringValue?: (item: Value) => string
  filter?: ((item: Value, query: string) => boolean) | null
  disabled?: boolean
  readOnly?: boolean
  required?: boolean
  name?: string
  autoHighlight?: boolean
}

function Combobox<
  Value = unknown,
  Multiple extends boolean | undefined = false,
>({
  children,
  items,
  filteredItems: filteredItemsProp,
  multiple: multipleProp,
  value: valueProp,
  defaultValue,
  onValueChange,
  open: openProp,
  defaultOpen = false,
  onOpenChange,
  inputValue: inputValueProp,
  defaultInputValue,
  onInputValueChange,
  itemToStringLabel,
  itemToStringValue,
  filter,
  disabled = false,
  readOnly = false,
}: ComboboxProps<Value, Multiple>) {
  const multiple = Boolean(multipleProp)

  const [internalOpen, setInternalOpen] = React.useState(defaultOpen)
  const open = openProp !== undefined ? openProp : internalOpen

  const [internalValue, setInternalValue] = React.useState<unknown>(() => {
    if (defaultValue !== undefined) return defaultValue
    return multiple ? [] : null
  })
  const selectedValue = valueProp !== undefined ? valueProp : internalValue

  const [internalInputValue, setInternalInputValue] = React.useState<string>(
    () => {
      if (defaultInputValue !== undefined) return defaultInputValue
      if (!multiple && defaultValue != null && !Array.isArray(defaultValue)) {
        return getComboboxItemLabel(
          defaultValue as Value,
          itemToStringLabel,
          itemToStringValue
        )
      }
      return ""
    }
  )
  const inputValue =
    inputValueProp !== undefined ? inputValueProp : internalInputValue

  const [highlightedId, setHighlightedId] = React.useState<string | null>(null)
  const [hasChips, setHasChips] = React.useState(false)
  const [staticItemCount, setStaticItemCount] = React.useState(0)

  const anchorRef = React.useRef<HTMLElement | null>(null)
  const inputRef = React.useRef<HTMLInputElement | null>(null)
  const listRef = React.useRef<HTMLDivElement | null>(null)
  const itemRegistryRef = React.useRef<Map<string, RegisteredComboboxItem>>(
    new Map()
  )
  const pendingOpenHighlightRef = React.useRef<"first" | "last">("first")
  const listId = React.useId()

  const setInputValue = React.useCallback(
    (next: string) => {
      if (inputValueProp === undefined) {
        setInternalInputValue(next)
      }
      onInputValueChange?.(next)
    },
    [inputValueProp, onInputValueChange]
  )

  const updateSelectedValue = React.useCallback(
    (next: unknown) => {
      if (valueProp === undefined) {
        setInternalValue(next)
      }
      onValueChange?.(next as ComboboxValueType<Value, Multiple>)
    },
    [valueProp, onValueChange]
  )

  const setOpen = React.useCallback(
    (next: boolean, reason: ComboboxCloseReason = "toggle") => {
      if (disabled && next) return
      if (openProp === undefined) {
        setInternalOpen(next)
      }
      if (open !== next) {
        onOpenChange?.(next)
      }
      if (!next && reason !== "select") {
        if (multiple) {
          if (inputValue !== "") {
            setInputValue("")
          }
        } else {
          const expected =
            selectedValue != null && !Array.isArray(selectedValue)
              ? getComboboxItemLabel(
                  selectedValue as Value,
                  itemToStringLabel,
                  itemToStringValue
                )
              : ""
          if (inputValue !== expected) {
            setInputValue(expected)
          }
        }
      }
    },
    [
      disabled,
      openProp,
      open,
      onOpenChange,
      multiple,
      inputValue,
      setInputValue,
      selectedValue,
      itemToStringLabel,
      itemToStringValue,
    ]
  )

  const hasItemsProp = items !== undefined || filteredItemsProp !== undefined
  const resolvedItems = React.useMemo(() => items ?? [], [items])

  const filteredItems = React.useMemo(() => {
    if (filteredItemsProp !== undefined) {
      return filteredItemsProp
    }
    if (!items) return []
    return filterComboboxItems({
      items,
      inputValue,
      multiple,
      selectedValue: selectedValue as Value | Value[] | null | undefined,
      itemToStringLabel,
      itemToStringValue,
      filter,
    })
  }, [
    filteredItemsProp,
    items,
    inputValue,
    multiple,
    selectedValue,
    itemToStringLabel,
    itemToStringValue,
    filter,
  ])

  const isEmpty = hasItemsProp
    ? filteredItems.length === 0
    : staticItemCount === 0

  const getOrderedItems = React.useCallback((): RegisteredComboboxItem[] => {
    const container = listRef.current
    if (!container) return []
    const elements = container.querySelectorAll<HTMLElement>(
      "[data-slot='combobox-item']"
    )
    const ordered: RegisteredComboboxItem[] = []
    for (const el of elements) {
      const entry = itemRegistryRef.current.get(el.id)
      if (entry) ordered.push(entry)
    }
    return ordered
  }, [])

  const registerItem = React.useCallback(
    (item: RegisteredComboboxItem) => {
      const prevSize = itemRegistryRef.current.size
      itemRegistryRef.current.set(item.id, item)
      if (!hasItemsProp && itemRegistryRef.current.size !== prevSize) {
        setStaticItemCount(itemRegistryRef.current.size)
      }
    },
    [hasItemsProp]
  )

  const unregisterItem = React.useCallback(
    (id: string) => {
      const deleted = itemRegistryRef.current.delete(id)
      if (!hasItemsProp && deleted) {
        setStaticItemCount(itemRegistryRef.current.size)
      }
    },
    [hasItemsProp]
  )

  React.useEffect(() => {
    if (!open) {
      setHighlightedId(null)
      pendingOpenHighlightRef.current = "first"
      return
    }
    const ordered = getOrderedItems()
    if (ordered.length === 0) {
      setHighlightedId(null)
      return
    }
    setHighlightedId((prev) => {
      if (prev) {
        const existing = ordered.find((item) => item.id === prev)
        if (existing && !existing.disabled) return prev
      }
      if (pendingOpenHighlightRef.current === "last") {
        pendingOpenHighlightRef.current = "first"
        const lastIdx = findLastEnabledIndex(ordered)
        return lastIdx >= 0 ? ordered[lastIdx].id : null
      }
      if (!multiple && selectedValue != null && !Array.isArray(selectedValue)) {
        const selectedEntry = ordered.find(
          (entry) =>
            !entry.disabled &&
            isComboboxItemSelected(
              entry.value as Value,
              selectedValue as Value,
              false,
              itemToStringValue
            )
        )
        if (selectedEntry) return selectedEntry.id
      }
      const firstIdx = findFirstEnabledIndex(ordered)
      return firstIdx >= 0 ? ordered[firstIdx].id : null
    })
  }, [
    open,
    filteredItems,
    multiple,
    selectedValue,
    itemToStringValue,
    getOrderedItems,
  ])

  const selectItem = React.useCallback(
    (item: unknown) => {
      if (disabled || readOnly) return
      const nextValue = toggleComboboxSelection({
        item: item as Value,
        selectedValue: selectedValue as Value | Value[] | null | undefined,
        multiple,
        itemToStringValue,
      })
      if (!multiple) {
        const nextLabel = getComboboxItemLabel(
          item as Value,
          itemToStringLabel,
          itemToStringValue
        )
        setOpen(false, "select")
        setInputValue(nextLabel)
      }
      updateSelectedValue(nextValue)
    },
    [
      disabled,
      readOnly,
      selectedValue,
      multiple,
      itemToStringValue,
      itemToStringLabel,
      setOpen,
      setInputValue,
      updateSelectedValue,
    ]
  )

  const removeAtIndex = React.useCallback(
    (index: number) => {
      if (disabled || readOnly || !multiple) return
      const current = Array.isArray(selectedValue) ? selectedValue : []
      const next = removeSelectedItemAtIndex(current, index)
      updateSelectedValue(next)
    },
    [disabled, readOnly, multiple, selectedValue, updateSelectedValue]
  )

  const removeLastChip = React.useCallback(() => {
    if (disabled || readOnly || !multiple) return
    const current = Array.isArray(selectedValue) ? selectedValue : []
    if (current.length === 0) return
    const next = removeLastSelectedItem(current)
    updateSelectedValue(next)
  }, [disabled, readOnly, multiple, selectedValue, updateSelectedValue])

  const clearSelection = React.useCallback(() => {
    if (disabled || readOnly) return
    updateSelectedValue(multiple ? [] : null)
    setInputValue("")
    inputRef.current?.focus()
  }, [disabled, readOnly, multiple, updateSelectedValue, setInputValue])

  const handleInputKeyDown = React.useCallback(
    (e: React.KeyboardEvent<HTMLInputElement>) => {
      if (disabled) return

      if (e.key === "ArrowDown" || e.key === "ArrowUp") {
        e.preventDefault()
        const direction: 1 | -1 = e.key === "ArrowDown" ? 1 : -1
        if (!open) {
          pendingOpenHighlightRef.current =
            direction === 1 ? "first" : "last"
          setOpen(true, "input")
          return
        }
        const ordered = getOrderedItems()
        const currentIdx = ordered.findIndex(
          (item) => item.id === highlightedId
        )
        const nextIdx = findNextEnabledIndex(ordered, currentIdx, direction, true)
        if (nextIdx >= 0) {
          const nextItem = ordered[nextIdx]
          setHighlightedId(nextItem.id)
          nextItem.element?.scrollIntoView({ block: "nearest" })
        }
        return
      }

      if (e.key === "Enter") {
        if (!open) return
        const ordered = getOrderedItems()
        const highlightedIdx = ordered.findIndex(
          (item) => item.id === highlightedId
        )
        if (
          canSelectHighlightedOnEnter({
            open,
            items: ordered,
            highlightedIndex: highlightedIdx,
          })
        ) {
          e.preventDefault()
          selectItem(ordered[highlightedIdx].value)
        }
        return
      }

      if (e.key === "Escape") {
        if (open) {
          e.preventDefault()
          e.stopPropagation()
          setOpen(false, "dismiss")
        }
      }
    },
    [
      disabled,
      open,
      setOpen,
      getOrderedItems,
      highlightedId,
      selectItem,
    ]
  )

  const contextValue = React.useMemo<ComboboxContextValue>(
    () => ({
      open,
      setOpen,
      inputValue,
      setInputValue,
      selectedValue,
      multiple,
      disabled,
      readOnly,
      items: resolvedItems,
      filteredItems,
      hasItemsProp,
      isEmpty,
      itemToStringLabel,
      itemToStringValue,
      anchorRef,
      inputRef,
      listRef,
      listId,
      highlightedId,
      setHighlightedId,
      hasChips,
      setHasChips,
      registerItem,
      unregisterItem,
      selectItem,
      removeAtIndex,
      removeLastChip,
      clearSelection,
      handleInputKeyDown,
    }),
    [
      open,
      setOpen,
      inputValue,
      setInputValue,
      selectedValue,
      multiple,
      disabled,
      readOnly,
      resolvedItems,
      filteredItems,
      hasItemsProp,
      isEmpty,
      itemToStringLabel,
      itemToStringValue,
      listId,
      highlightedId,
      hasChips,
      registerItem,
      unregisterItem,
      selectItem,
      removeAtIndex,
      removeLastChip,
      clearSelection,
      handleInputKeyDown,
    ]
  )

  return (
    <ComboboxContext.Provider value={contextValue}>
      <PopoverPrimitive.Root
        open={open}
        onOpenChange={(next) => setOpen(next, next ? "toggle" : "dismiss")}
        modal={false}
      >
        {children}
      </PopoverPrimitive.Root>
    </ComboboxContext.Provider>
  )
}

function ComboboxValue({
  children,
  placeholder,
  ...props
}: {
  children?: React.ReactNode | ((selectedValue: any) => React.ReactNode)
  placeholder?: React.ReactNode
} & Omit<React.ComponentProps<"span">, "children">) {
  const ctx = useComboboxContext("ComboboxValue")
  let content: React.ReactNode
  if (typeof children === "function") {
    content = children(ctx.selectedValue)
  } else if (children !== undefined) {
    content = React.Children.map(children, (child, index) => {
      if (!React.isValidElement(child)) return child
      return (
        <ComboboxChipIndexContext.Provider
          key={child.key ?? index}
          value={index}
        >
          {child}
        </ComboboxChipIndexContext.Provider>
      )
    })
  } else {
    const label = Array.isArray(ctx.selectedValue)
      ? ctx.selectedValue
          .map((item) =>
            getComboboxItemLabel(
              item,
              ctx.itemToStringLabel,
              ctx.itemToStringValue
            )
          )
          .join(", ")
      : getComboboxItemLabel(
          ctx.selectedValue,
          ctx.itemToStringLabel,
          ctx.itemToStringValue
        )
    content = label || placeholder || null
  }

  return (
    <span data-slot="combobox-value" className="contents" {...props}>
      {content}
    </span>
  )
}

function ComboboxTrigger({
  className,
  children,
  disabled: disabledProp,
  onClick,
  ...props
}: React.ComponentProps<"button">) {
  const ctx = useComboboxContext("ComboboxTrigger")
  const isDisabled = Boolean(disabledProp ?? ctx.disabled)

  return (
    <button
      type="button"
      data-slot="combobox-trigger"
      data-state={ctx.open ? "open" : "closed"}
      data-pressed={ctx.open ? "" : undefined}
      aria-expanded={ctx.open}
      aria-controls={ctx.listId}
      disabled={isDisabled}
      className={cn("[&_svg:not([class*='size-'])]:size-4", className)}
      onClick={(e) => {
        onClick?.(e)
        if (e.defaultPrevented || isDisabled) return
        e.stopPropagation()
        ctx.setOpen(!ctx.open, "toggle")
        ctx.inputRef.current?.focus()
      }}
      {...props}
    >
      {children}
      <ChevronDownIcon className="pointer-events-none size-4 text-muted-foreground" />
    </button>
  )
}

function ComboboxClear({
  className,
  disabled: disabledProp,
  onClick,
  ...props
}: React.ComponentProps<typeof InputGroupButton>) {
  const ctx = useComboboxContext("ComboboxClear")
  const isDisabled = Boolean(disabledProp ?? ctx.disabled)
  const show =
    !ctx.readOnly &&
    hasComboboxClearableValue({
      selectedValue: ctx.selectedValue,
      inputValue: ctx.inputValue,
      multiple: ctx.multiple,
    })

  if (!show) return null

  return (
    <InputGroupButton
      data-slot="combobox-clear"
      variant="ghost"
      size="icon-xs"
      disabled={isDisabled}
      aria-label={t("Clear")}
      className={cn(className)}
      onClick={(e) => {
        onClick?.(e)
        if (e.defaultPrevented || isDisabled) return
        e.stopPropagation()
        ctx.clearSelection()
      }}
      {...props}
    >
      <XIcon className="pointer-events-none" />
    </InputGroupButton>
  )
}

function ComboboxInput({
  className,
  children,
  disabled = false,
  showTrigger = true,
  showClear = false,
  onChange,
  onClick,
  onKeyDown,
  ref,
  ...props
}: Omit<React.ComponentProps<"input">, "value" | "defaultValue"> & {
  showTrigger?: boolean
  showClear?: boolean
}) {
  const ctx = useComboboxContext("ComboboxInput")
  const isDisabled = Boolean(disabled || ctx.disabled)

  return (
    <PopoverPrimitive.Anchor asChild>
      <InputGroup
        ref={(node) => {
          ctx.anchorRef.current = node
        }}
        className={cn("w-auto", className)}
        onClick={(e) => {
          if (isDisabled) return
          if ((e.target as HTMLElement).closest("button")) return
          if (!ctx.open) ctx.setOpen(true, "input")
          ctx.inputRef.current?.focus()
        }}
      >
        <InputGroupInput
          ref={mergeRefs(ctx.inputRef, ref)}
          role="combobox"
          aria-expanded={ctx.open}
          aria-controls={ctx.listId}
          aria-autocomplete="list"
          aria-activedescendant={
            ctx.open && ctx.highlightedId ? ctx.highlightedId : undefined
          }
          disabled={isDisabled}
          readOnly={ctx.readOnly}
          value={ctx.inputValue}
          onClick={(e) => {
            onClick?.(e)
            if (isDisabled) return
            if (!ctx.open) ctx.setOpen(true, "input")
          }}
          onChange={(e) => {
            onChange?.(e)
            if (isDisabled || ctx.readOnly) return
            ctx.setInputValue(e.target.value)
            if (!ctx.open) ctx.setOpen(true, "input")
          }}
          onKeyDown={(e) => {
            onKeyDown?.(e)
            if (!e.defaultPrevented) {
              ctx.handleInputKeyDown(e)
            }
          }}
          {...props}
        />
        <InputGroupAddon align="inline-end">
          {showTrigger && (
            <InputGroupButton
              size="icon-xs"
              variant="ghost"
              asChild
              data-slot="input-group-button"
              className="group-has-data-[slot=combobox-clear]/input-group:hidden data-pressed:bg-transparent"
              disabled={isDisabled}
            >
              <ComboboxTrigger />
            </InputGroupButton>
          )}
          {showClear && <ComboboxClear disabled={isDisabled} />}
        </InputGroupAddon>
        {children}
      </InputGroup>
    </PopoverPrimitive.Anchor>
  )
}

function ComboboxContent({
  className,
  side = "bottom",
  sideOffset = 6,
  align = "start",
  alignOffset = 0,
  anchor,
  portalContainer,
  onOpenAutoFocus,
  onCloseAutoFocus,
  onEscapeKeyDown,
  onInteractOutside,
  children,
  ...props
}: React.ComponentProps<typeof PopoverPrimitive.Content> & {
  anchor?: React.RefObject<HTMLElement | null> | HTMLElement | null
  portalContainer?: HTMLElement | null | React.RefObject<HTMLElement | null>
}) {
  "use no memo"
  const ctx = useComboboxContext("ComboboxContent")
  const [resolvedContainer, setResolvedContainer] = React.useState<
    HTMLElement | undefined
  >(() =>
    portalContainer != null &&
    typeof portalContainer === "object" &&
    "current" in portalContainer
      ? undefined
      : (portalContainer ?? undefined)
  )

  React.useLayoutEffect(() => {
    setResolvedContainer(resolvePortalContainer(portalContainer))
  }, [portalContainer, ctx.open])

  const anchorVirtualRef = React.useMemo(() => {
    if (!anchor) return undefined
    if (typeof anchor === "object" && "current" in anchor) {
      return anchor as React.RefObject<HTMLElement>
    }
    return { current: anchor } as React.RefObject<HTMLElement>
  }, [anchor])

  return (
    <>
      {anchorVirtualRef && (
        <PopoverPrimitive.Anchor virtualRef={anchorVirtualRef} />
      )}
      <PopoverPrimitive.Portal container={resolvedContainer}>
        <PopoverPrimitive.Content
          data-slot="combobox-content"
          data-chips={ctx.hasChips || !!anchor}
          data-empty={ctx.isEmpty ? "" : undefined}
          side={side}
          sideOffset={sideOffset}
          align={align}
          alignOffset={alignOffset}
          onOpenAutoFocus={(e) => {
            e.preventDefault()
            onOpenAutoFocus?.(e)
          }}
          onCloseAutoFocus={(e) => {
            e.preventDefault()
            onCloseAutoFocus?.(e)
          }}
          onEscapeKeyDown={(e) => {
            e.stopPropagation()
            onEscapeKeyDown?.(e)
          }}
          onInteractOutside={(e) => {
            const target = e.detail.originalEvent.target as Node | null
            if (target && ctx.anchorRef.current?.contains(target)) {
              e.preventDefault()
              return
            }
            onInteractOutside?.(e)
          }}
          className={cn(
            "group/combobox-content relative isolate z-50 max-h-(--radix-popover-content-available-height) w-(--radix-popover-trigger-width) max-w-(--radix-popover-content-available-width) min-w-(--radix-popover-trigger-width) origin-(--radix-popover-content-transform-origin) overflow-hidden rounded-lg bg-popover text-popover-foreground shadow-md ring-1 ring-foreground/10 outline-hidden duration-100 data-[side=bottom]:slide-in-from-top-2 data-[side=left]:slide-in-from-right-2 data-[side=right]:slide-in-from-left-2 data-[side=top]:slide-in-from-bottom-2 *:data-[slot=input-group]:m-1 *:data-[slot=input-group]:mb-0 *:data-[slot=input-group]:h-8 *:data-[slot=input-group]:border-input/30 *:data-[slot=input-group]:bg-input/30 *:data-[slot=input-group]:shadow-none data-open:animate-in data-open:fade-in-0 data-open:zoom-in-95 data-closed:animate-out data-closed:fade-out-0 data-closed:zoom-out-95",
            className
          )}
          {...props}
        >
          {children}
        </PopoverPrimitive.Content>
      </PopoverPrimitive.Portal>
    </>
  )
}

function ComboboxList({
  className,
  children,
  ref,
  ...props
}: Omit<React.ComponentProps<"div">, "children"> & {
  children?: React.ReactNode | ((item: any, index: number) => React.ReactNode)
}) {
  const ctx = useComboboxContext("ComboboxList")
  const rendered =
    typeof children === "function"
      ? ctx.filteredItems.map((item, index) => children(item, index))
      : children

  return (
    <div
      ref={mergeRefs(ctx.listRef, ref)}
      id={ctx.listId}
      role="listbox"
      aria-multiselectable={ctx.multiple || undefined}
      data-slot="combobox-list"
      data-empty={ctx.isEmpty ? "" : undefined}
      className={cn(
        "no-scrollbar max-h-[min(calc(--spacing(72)---spacing(9)),calc(var(--radix-popover-content-available-height)---spacing(9)))] scroll-py-1 overflow-y-auto overscroll-contain p-1 data-empty:p-0",
        className
      )}
      {...props}
    >
      {rendered}
    </div>
  )
}

function ComboboxItem({
  className,
  children,
  value,
  disabled = false,
  onClick,
  onMouseDown,
  onMouseMove,
  ref,
  ...props
}: Omit<React.ComponentProps<"div">, "value"> & {
  value: unknown
  disabled?: boolean
}) {
  const ctx = useComboboxContext("ComboboxItem")
  const itemId = React.useId()
  const elementRef = React.useRef<HTMLDivElement | null>(null)

  const selected = isComboboxItemSelected(
    value,
    ctx.selectedValue,
    ctx.multiple,
    ctx.itemToStringValue
  )
  const highlighted = ctx.highlightedId === itemId

  React.useLayoutEffect(() => {
    ctx.registerItem({
      id: itemId,
      value,
      disabled: Boolean(disabled),
      element: elementRef.current,
    })
    return () => {
      ctx.unregisterItem(itemId)
    }
  }, [ctx.registerItem, ctx.unregisterItem, itemId, value, disabled])

  return (
    <div
      ref={mergeRefs(elementRef, ref)}
      id={itemId}
      role="option"
      aria-selected={selected}
      aria-disabled={disabled || undefined}
      data-slot="combobox-item"
      data-selected={selected ? "true" : undefined}
      data-highlighted={highlighted ? "" : undefined}
      data-disabled={disabled ? "true" : undefined}
      className={cn(
        "relative flex w-full cursor-default items-center gap-2 rounded-md py-1 pr-8 pl-1.5 text-sm outline-hidden select-none data-highlighted:bg-accent data-highlighted:text-accent-foreground not-data-[variant=destructive]:data-highlighted:**:text-accent-foreground data-disabled:pointer-events-none data-disabled:opacity-50 [&_svg]:pointer-events-none [&_svg]:shrink-0 [&_svg:not([class*='size-'])]:size-4",
        className
      )}
      onMouseDown={(e) => {
        onMouseDown?.(e)
        e.preventDefault()
      }}
      onMouseMove={(e) => {
        onMouseMove?.(e)
        if (!disabled && ctx.highlightedId !== itemId) {
          ctx.setHighlightedId(itemId)
        }
      }}
      onClick={(e) => {
        onClick?.(e)
        if (e.defaultPrevented || disabled) return
        ctx.selectItem(value)
      }}
      {...props}
    >
      {children}
      {selected && (
        <span
          data-slot="combobox-item-indicator"
          className="pointer-events-none absolute right-2 flex size-4 items-center justify-center"
        >
          <CheckIcon className="pointer-events-none" />
        </span>
      )}
    </div>
  )
}

function ComboboxGroup({
  className,
  ...props
}: React.ComponentProps<"div">) {
  return (
    <div
      role="group"
      data-slot="combobox-group"
      className={cn(className)}
      {...props}
    />
  )
}

function ComboboxLabel({
  className,
  ...props
}: React.ComponentProps<"div">) {
  return (
    <div
      data-slot="combobox-label"
      className={cn("px-2 py-1.5 text-xs text-muted-foreground", className)}
      {...props}
    />
  )
}

function ComboboxCollection({
  children,
}: {
  children?: React.ReactNode | ((item: any, index: number) => React.ReactNode)
}) {
  const ctx = useComboboxContext("ComboboxCollection")
  if (typeof children === "function") {
    return <>{ctx.filteredItems.map((item, index) => children(item, index))}</>
  }
  return <>{children}</>
}

function ComboboxEmpty({
  className,
  ...props
}: React.ComponentProps<"div">) {
  return (
    <div
      data-slot="combobox-empty"
      className={cn(
        "hidden w-full justify-center py-2 text-center text-sm text-muted-foreground group-data-empty/combobox-content:flex",
        className
      )}
      {...props}
    />
  )
}

function ComboboxSeparator({
  className,
  ...props
}: React.ComponentProps<"div">) {
  return (
    <div
      role="separator"
      data-slot="combobox-separator"
      className={cn("-mx-1 my-1 h-px bg-border", className)}
      {...props}
    />
  )
}

function ComboboxChips({
  className,
  onClick,
  ref,
  ...props
}: React.ComponentProps<"div">) {
  const ctx = useComboboxContext("ComboboxChips")

  React.useLayoutEffect(() => {
    ctx.setHasChips(true)
    return () => ctx.setHasChips(false)
  }, [ctx.setHasChips])

  return (
    <PopoverPrimitive.Anchor asChild>
      <div
        ref={mergeRefs((node: HTMLDivElement | null) => {
          ctx.anchorRef.current = node
        }, ref)}
        data-slot="combobox-chips"
        aria-disabled={ctx.disabled || undefined}
        className={cn(
          "flex min-h-8 flex-wrap items-center gap-1 rounded-lg border border-input bg-transparent bg-clip-padding px-2.5 py-1 text-sm transition-colors focus-within:border-ring focus-within:ring-3 focus-within:ring-ring/50 has-aria-invalid:border-destructive has-aria-invalid:ring-3 has-aria-invalid:ring-destructive/20 has-data-[slot=combobox-chip]:px-1 dark:bg-input/30 dark:has-aria-invalid:border-destructive/50 dark:has-aria-invalid:ring-destructive/40",
          ctx.disabled && "pointer-events-none opacity-50",
          className
        )}
        onClick={(e) => {
          onClick?.(e)
          if (e.defaultPrevented || ctx.disabled) return
          if ((e.target as HTMLElement).closest("button")) return
          ctx.inputRef.current?.focus()
          if (!ctx.open) ctx.setOpen(true, "input")
        }}
        {...props}
      />
    </PopoverPrimitive.Anchor>
  )
}

function ComboboxChip({
  className,
  children,
  showRemove = true,
  disabled = false,
  ...props
}: React.ComponentProps<"div"> & {
  showRemove?: boolean
  disabled?: boolean
}) {
  const ctx = useComboboxContext("ComboboxChip")
  const chipIndex = React.useContext(ComboboxChipIndexContext)
  const isDisabled = Boolean(disabled || ctx.disabled || ctx.readOnly)

  return (
    <div
      data-slot="combobox-chip"
      data-disabled={isDisabled ? "true" : undefined}
      className={cn(
        "flex h-[calc(--spacing(5.25))] w-fit items-center justify-center gap-1 rounded-sm bg-muted px-1.5 text-xs font-medium whitespace-nowrap text-foreground has-disabled:pointer-events-none has-disabled:cursor-not-allowed has-disabled:opacity-50 has-data-[slot=combobox-chip-remove]:pr-0",
        className
      )}
      {...props}
    >
      {children}
      {showRemove && (
        <Button
          type="button"
          variant="ghost"
          size="icon-xs"
          tabIndex={-1}
          disabled={isDisabled}
          aria-label={t("Remove")}
          className="-ml-1 opacity-50 hover:opacity-100"
          data-slot="combobox-chip-remove"
          onClick={(e) => {
            e.stopPropagation()
            if (isDisabled || chipIndex === null) return
            ctx.removeAtIndex(chipIndex)
            ctx.inputRef.current?.focus()
          }}
        >
          <XIcon className="pointer-events-none" />
        </Button>
      )}
    </div>
  )
}

function ComboboxChipsInput({
  className,
  disabled = false,
  onChange,
  onClick,
  onKeyDown,
  ref,
  ...props
}: Omit<React.ComponentProps<"input">, "value" | "defaultValue">) {
  const ctx = useComboboxContext("ComboboxChipsInput")
  const isDisabled = Boolean(disabled || ctx.disabled)

  return (
    <input
      ref={mergeRefs(ctx.inputRef, ref)}
      data-slot="combobox-chip-input"
      role="combobox"
      aria-expanded={ctx.open}
      aria-controls={ctx.listId}
      aria-autocomplete="list"
      aria-activedescendant={
        ctx.open && ctx.highlightedId ? ctx.highlightedId : undefined
      }
      disabled={isDisabled}
      readOnly={ctx.readOnly}
      value={ctx.inputValue}
      className={cn("min-w-16 flex-1 bg-transparent outline-none", className)}
      onClick={(e) => {
        onClick?.(e)
        if (isDisabled) return
        if (!ctx.open) ctx.setOpen(true, "input")
      }}
      onChange={(e) => {
        onChange?.(e)
        if (isDisabled || ctx.readOnly) return
        ctx.setInputValue(e.target.value)
        if (!ctx.open) ctx.setOpen(true, "input")
      }}
      onKeyDown={(e) => {
        onKeyDown?.(e)
        if (e.defaultPrevented) return
        if (e.key === "Backspace" && ctx.inputValue === "" && !isDisabled) {
          ctx.removeLastChip()
          return
        }
        ctx.handleInputKeyDown(e)
      }}
      {...props}
    />
  )
}

function useComboboxAnchor() {
  return React.useRef<HTMLDivElement | null>(null)
}

export {
  Combobox,
  ComboboxInput,
  ComboboxContent,
  ComboboxList,
  ComboboxItem,
  ComboboxGroup,
  ComboboxLabel,
  ComboboxCollection,
  ComboboxEmpty,
  ComboboxSeparator,
  ComboboxChips,
  ComboboxChip,
  ComboboxChipsInput,
  ComboboxTrigger,
  ComboboxValue,
  useComboboxAnchor,
}
