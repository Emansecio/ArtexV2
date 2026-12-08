export interface NativeDropDetail {
  dirs: string[];
  files: string[];
}

interface ArtexWebKitWindow extends Window {
  __ARTEX_DESKTOP__?: boolean;
  webkit?: {
    messageHandlers?: {
      artexPickDirectory?: {
        postMessage: (body: Record<string, unknown>) => Promise<unknown>;
      };
    };
  };
}

/** Returns true when running inside the native macOS WKWebView host. */
export function isNativeDesktopApp(): boolean {
  if (typeof window === "undefined") return false;
  const w = window as ArtexWebKitWindow;
  return w.__ARTEX_DESKTOP__ === true || typeof w.webkit?.messageHandlers?.artexPickDirectory?.postMessage === "function";
}

/** Returns true when the native NSOpenPanel directory picker bridge is registered. */
export function canPickDirectoriesNatively(): boolean {
  if (typeof window === "undefined") return false;
  const w = window as ArtexWebKitWindow;
  return typeof w.webkit?.messageHandlers?.artexPickDirectory?.postMessage === "function";
}

/** Opens the native directory picker if available; returns null when unavailable. */
export async function pickDirectoriesNative(): Promise<string[] | null> {
  if (!canPickDirectoriesNatively()) return null;
  const w = window as ArtexWebKitWindow;
  const result = await w.webkit?.messageHandlers?.artexPickDirectory?.postMessage({});
  if (!Array.isArray(result)) return [];
  return result.filter((item): item is string => typeof item === "string" && item.trim().length > 0);
}

/** Subscribes to native Finder drag-and-drop events dispatched by the macOS webview. */
export function subscribeNativeDrop(handler: (detail: NativeDropDetail) => void): () => void {
  if (typeof window === "undefined") {
    return () => {
      // No-op during SSR.
    };
  }
  const listener = (event: Event) => {
    const detail = (event as CustomEvent<Partial<NativeDropDetail> | null | undefined>).detail;
    if (!detail || typeof detail !== "object") return;
    const dirs = Array.isArray(detail.dirs)
      ? detail.dirs.filter((d): d is string => typeof d === "string" && d.trim().length > 0)
      : [];
    const files = Array.isArray(detail.files)
      ? detail.files.filter((f): f is string => typeof f === "string" && f.trim().length > 0)
      : [];
    if (dirs.length === 0 && files.length === 0) return;
    handler({ dirs, files });
  };
  window.addEventListener("artex-native-drop", listener);
  return () => window.removeEventListener("artex-native-drop", listener);
}
