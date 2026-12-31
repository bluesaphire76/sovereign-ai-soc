"use client";

import { useEffect } from "react";

/** Load now and then again and again, faster while something is moving. */
export function usePolling(load: () => Promise<void>, moving: boolean) {
  useEffect(() => {
    const timer = window.setTimeout(() => void load(), 0);
    const interval = window.setInterval(() => void load(), moving ? 3_000 : 30_000);

    return () => {
      window.clearTimeout(timer);
      window.clearInterval(interval);
    };
  }, [load, moving]);
}
