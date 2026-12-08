"use client"

import * as React from "react"
import { Toaster as Sonner, type ToasterProps } from "sonner"
import { CircleCheckIcon, InfoIcon, TriangleAlertIcon, OctagonXIcon, Loader2Icon } from "lucide-react"

import { t } from "@/i18n"
import { useOptionalResolvedThemeMode } from "@/stores/preferences/preferences-provider"

const Toaster = ({ toastOptions, ...props }: ToasterProps) => {
  const resolvedTheme = useOptionalResolvedThemeMode()

  // Sonner 2.x sets `interacting = true` on pointerdown inside the toaster <ol>
  // and only clears it on pointerup on that same <ol>. Selecting/copying error
  // text and releasing outside the toast (or blurring the WKWebView window)
  // leaves `interacting` stuck true, freezing all auto-dismiss timers forever.
  React.useEffect(() => {
    let pointerStartedInToaster = false

    const releaseIfStuck = (target: EventTarget | null, forceLeave: boolean) => {
      const wasInteracting = pointerStartedInToaster
      if (!wasInteracting && !forceLeave) return
      const toaster = document.querySelector<HTMLElement>("[data-sonner-toaster]")
      if (!toaster) {
        pointerStartedInToaster = false
        return
      }
      const inside = target instanceof Node && toaster.contains(target)
      if (!inside || forceLeave) {
        pointerStartedInToaster = false
        if (wasInteracting) {
          toaster.dispatchEvent(new PointerEvent("pointerup", { bubbles: true }))
        }
        toaster.dispatchEvent(new MouseEvent("mouseleave", { bubbles: false }))
      } else {
        pointerStartedInToaster = false
      }
    }

    const onPointerDown = (e: PointerEvent) => {
      if (!e.isTrusted) return
      const toaster = document.querySelector<HTMLElement>("[data-sonner-toaster]")
      pointerStartedInToaster = Boolean(toaster && e.target instanceof Node && toaster.contains(e.target))
    }
    const onPointerUp = (e: PointerEvent) => {
      if (!e.isTrusted) return
      releaseIfStuck(e.target, false)
    }
    const onPointerCancel = () => releaseIfStuck(null, true)
    const onBlur = () => releaseIfStuck(null, true)

    window.addEventListener("pointerdown", onPointerDown, true)
    window.addEventListener("pointerup", onPointerUp, true)
    window.addEventListener("pointercancel", onPointerCancel, true)
    window.addEventListener("blur", onBlur)
    return () => {
      window.removeEventListener("pointerdown", onPointerDown, true)
      window.removeEventListener("pointerup", onPointerUp, true)
      window.removeEventListener("pointercancel", onPointerCancel, true)
      window.removeEventListener("blur", onBlur)
    }
  }, [])

  return (
    <Sonner
      className="toaster group"
      closeButton
      duration={5000}
      icons={{
        success: <CircleCheckIcon className="size-4" />,
        info: <InfoIcon className="size-4" />,
        warning: <TriangleAlertIcon className="size-4" />,
        error: <OctagonXIcon className="size-4" />,
        loading: <Loader2Icon className="size-4 animate-spin" />,
      }}
      style={
        {
          "--normal-bg": "var(--popover)",
          "--normal-text": "var(--popover-foreground)",
          "--normal-border": "var(--border)",
          "--border-radius": "var(--radius)",
        } as React.CSSProperties
      }
      toastOptions={{
        ...toastOptions,
        closeButtonAriaLabel: toastOptions?.closeButtonAriaLabel ?? t("Close"),
        classNames: {
          ...toastOptions?.classNames,
          toast: toastOptions?.classNames?.toast ?? "cn-toast",
        },
      }}
      {...props}
      theme={props.theme ?? resolvedTheme}
    />
  )
}

export { Toaster }
