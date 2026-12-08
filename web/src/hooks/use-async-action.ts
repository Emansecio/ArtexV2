"use client";
import { useCallback, useState } from "react";
import { toast } from "sonner";

export interface AsyncActionOptions<R> {
  successMessage?: string | ((result: R) => string | undefined);
  errorPrefix?: string;
  onSuccess?: (result: R) => void | Promise<void>;
  onError?: (err: unknown) => void;
}

export function errorMessage(err: unknown, fallback = "Operation failed"): string {
  return err instanceof Error ? err.message : String(err || fallback);
}

export function useAsyncAction<A extends unknown[], R>(
  fn: (...args: A) => Promise<R>,
  opts?: AsyncActionOptions<R>,
) {
  const [busy, setBusy] = useState(false);
  const run = useCallback(
    async (...args: A): Promise<R | undefined> => {
      setBusy(true);
      try {
        const res = await fn(...args);
        const msg = typeof opts?.successMessage === "function" ? opts.successMessage(res) : opts?.successMessage;
        if (msg) toast.success(msg);
        await opts?.onSuccess?.(res);
        return res;
      } catch (err) {
        opts?.onError?.(err);
        const msg = errorMessage(err);
        toast.error(opts?.errorPrefix ? `${opts.errorPrefix}: ${msg}` : msg);
        return undefined;
      } finally {
        setBusy(false);
      }
    },
    [fn, opts],
  );
  return { run, busy };
}
