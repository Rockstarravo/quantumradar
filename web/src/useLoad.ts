import { useCallback, useEffect, useRef, useState } from "react";
import { ApiError } from "./api";

export type Load<T> = { state: "loading" } | { state: "ok"; value: T } | { state: "error"; error: unknown };

// useLoad runs fetcher when key changes or retry is called, and drops
// answers to requests that a newer one has replaced.
//
// refresh reads again quietly, for a timed refresh: the fetcher is told
// it runs in the background, the page keeps what it shows until the new
// answer arrives, and a failed refresh keeps the last answer, except when
// the session has ended, which the page must say.
export function useLoad<T>(fetcher: (background: boolean) => Promise<T>, key: string): [Load<T>, () => void, () => void] {
  const [load, setLoad] = useState<Load<T>>({ state: "loading" });
  const [attempt, setAttempt] = useState(0);
  const latest = useRef(fetcher);
  latest.current = fetcher;
  // generation changes with every foreground read, so a refresh that
  // started before one cannot overwrite its answer.
  const generation = useRef(0);
  useEffect(() => {
    let current = true;
    const g = ++generation.current;
    setLoad({ state: "loading" });
    latest.current(false).then(
      (value) => current && g === generation.current && setLoad({ state: "ok", value }),
      (error: unknown) => current && g === generation.current && setLoad({ state: "error", error }),
    );
    return () => {
      current = false;
    };
  }, [key, attempt]);
  const refresh = useCallback(() => {
    const g = generation.current;
    latest.current(true).then(
      (value) => g === generation.current && setLoad({ state: "ok", value }),
      (error: unknown) => {
        if (g === generation.current && error instanceof ApiError && error.status === 401) setLoad({ state: "error", error });
      },
    );
  }, []);
  return [load, () => setAttempt((n) => n + 1), refresh];
}
