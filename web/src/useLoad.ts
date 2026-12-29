import { useCallback, useEffect, useRef, useState } from "react";
import { ApiError, type ReadOptions } from "./api";

export type Load<T> = { state: "loading" } | { state: "ok"; value: T } | { state: "error"; error: unknown };

// useLoad runs fetcher when key changes or retry is called, and drops
// answers to requests that a newer one has replaced. The fetcher hands on
// what it is given, so a replaced read, or one of a page that was left, is
// not tried again.
//
// refresh reads again quietly, for a timed refresh: the fetcher is told
// it runs in the background, the page keeps what it shows until the new
// answer arrives, and a failed refresh keeps the last answer, except when
// the session has ended, which the page must say.
export function useLoad<T>(fetcher: (o: ReadOptions) => Promise<T>, key: string): [Load<T>, () => void, () => void] {
  const [load, setLoad] = useState<Load<T>>({ state: "loading" });
  const [attempt, setAttempt] = useState(0);
  const latest = useRef(fetcher);
  latest.current = fetcher;
  // generation changes with every foreground read, so a refresh that
  // started before one cannot overwrite its answer.
  const generation = useRef(0);
  const wanted = useRef<AbortSignal>(undefined);
  useEffect(() => {
    const left = new AbortController();
    wanted.current = left.signal;
    const g = ++generation.current;
    setLoad({ state: "loading" });
    latest.current({ background: false, signal: left.signal }).then(
      (value) => !left.signal.aborted && g === generation.current && setLoad({ state: "ok", value }),
      (error: unknown) => !left.signal.aborted && g === generation.current && setLoad({ state: "error", error }),
    );
    return () => left.abort();
  }, [key, attempt]);
  const refresh = useCallback(() => {
    const g = generation.current;
    latest.current({ background: true, signal: wanted.current }).then(
      (value) => g === generation.current && setLoad({ state: "ok", value }),
      (error: unknown) => {
        if (g === generation.current && error instanceof ApiError && error.status === 401) setLoad({ state: "error", error });
      },
    );
  }, []);
  return [load, () => setAttempt((n) => n + 1), refresh];
}
