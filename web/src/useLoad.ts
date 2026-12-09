import { useEffect, useRef, useState } from "react";

export type Load<T> = { state: "loading" } | { state: "ok"; value: T } | { state: "error"; error: unknown };

// useLoad runs fetcher when key changes or retry is called, and drops
// answers to requests that a newer one has replaced.
export function useLoad<T>(fetcher: () => Promise<T>, key: string): [Load<T>, () => void] {
  const [load, setLoad] = useState<Load<T>>({ state: "loading" });
  const [attempt, setAttempt] = useState(0);
  const latest = useRef(fetcher);
  latest.current = fetcher;
  useEffect(() => {
    let current = true;
    setLoad({ state: "loading" });
    latest.current().then(
      (value) => current && setLoad({ state: "ok", value }),
      (error: unknown) => current && setLoad({ state: "error", error }),
    );
    return () => {
      current = false;
    };
  }, [key, attempt]);
  return [load, () => setAttempt((n) => n + 1)];
}
