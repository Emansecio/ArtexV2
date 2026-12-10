"use client";

import * as React from "react";

import { api } from "@/lib/api";

let cachedValue: boolean | null = null;
let inflight: Promise<void> | null = null;
let version = 0;
const listeners = new Set<() => void>();

function notifyListeners() {
  for (const listener of listeners) {
    listener();
  }
}

export function setCachedUnattendedMode(value: boolean): void {
  version += 1;
  if (cachedValue === value) return;
  cachedValue = value;
  notifyListeners();
}

export function refreshUnattendedMode(): Promise<void> {
  if (inflight !== null) return inflight;
  const startVersion = version;
  inflight = api
    .settings()
    .then((s) => {
      if (version !== startVersion) return;
      setCachedUnattendedMode(Boolean(s.unattended_mode));
    })
    .catch(() => {
      /* transient errors ignored; next explicit settings load will populate */
    })
    .finally(() => {
      inflight = null;
    });
  return inflight;
}

function subscribe(listener: () => void) {
  listeners.add(listener);
  if (cachedValue === null) {
    void refreshUnattendedMode();
  }
  return () => {
    listeners.delete(listener);
  };
}

export function useUnattendedMode(): boolean | null {
  return React.useSyncExternalStore(
    subscribe,
    () => cachedValue,
    () => null,
  );
}
