"use client";

import { useCallback, useEffect, useState } from "react";

/**
 * Selected tab of a page, kept in the URL hash so that it survives a reload
 * and can be linked. The first id is the default and leaves the URL clean.
 */
export function useHashTab<T extends string>(ids: readonly T[]): [T, (next: T) => void] {
  const [tab, setTab] = useState<T>(ids[0]);

  useEffect(() => {
    function readHash() {
      const fromHash = window.location.hash.replace("#", "");
      const match = ids.find((id) => id === fromHash);
      if (match) setTab(match);
    }

    // Read after hydration: the server does not know the hash.
    const timer = window.setTimeout(readHash, 0);
    window.addEventListener("hashchange", readHash);

    return () => {
      window.clearTimeout(timer);
      window.removeEventListener("hashchange", readHash);
    };
  }, [ids]);

  const selectTab = useCallback(
    (next: T) => {
      setTab(next);
      const url = `${window.location.pathname}${window.location.search}${
        next === ids[0] ? "" : `#${next}`
      }`;
      window.history.replaceState(window.history.state, "", url);
    },
    [ids]
  );

  return [tab, selectTab];
}
