import { useEffect, useState } from "react";
import { ApiError, describe } from "./api";
import { SignInLink } from "./signin";
import { CopyButton } from "./CopyButton";
import type { Load } from "./useLoad";

// Status renders the loading and error states of a Load, or nothing once
// it has a value. Loading shows placeholder lines, which fade in only after
// a moment so a quick answer does not flash them.
export function Status<T>({ load, retry }: { load: Load<T>; retry?: () => void }) {
  if (load.state === "loading")
    return (
      <div className="skeleton" role="status">
        <span className="visually-hidden">Loading…</span>
        <span className="skeleton-line" aria-hidden="true" />
        <span className="skeleton-line" aria-hidden="true" />
        <span className="skeleton-line" aria-hidden="true" />
      </div>
    );
  if (load.state === "error") {
    return (
      <p className="error" role="alert">
        {describe(load.error)}{" "}
        {load.error instanceof ApiError && load.error.status === 401 ? (
          <SignInLink />
        ) : (
          retry && (
            <button type="button" onClick={retry}>
              Try again
            </button>
          )
        )}
      </p>
    );
  }
  return null;
}

export function Time({ value }: { value: string | null }) {
  if (!value) return <span className="muted">never</span>;
  const d = new Date(value);
  return <time dateTime={value}>{Number.isNaN(d.getTime()) ? value : d.toLocaleString()}</time>;
}

// relativeTime says how long ago (or how far ahead) value is from now, in
// the largest unit that fits: "just now", "5 minutes ago", "in 2 hours".
export function relativeTime(value: string, now: number): string {
  const t = new Date(value).getTime();
  if (Number.isNaN(t)) return value;
  const seconds = Math.round((t - now) / 1000);
  const abs = Math.abs(seconds);
  if (abs < 45) return "just now";
  const [unit, size]: [Intl.RelativeTimeFormatUnit, number] = abs >= 86400 ? ["day", 86400] : abs >= 3600 ? ["hour", 3600] : ["minute", 60];
  return new Intl.RelativeTimeFormat("en", { numeric: "auto" }).format(Math.round(seconds / size), unit);
}

// useNow is the current time, updated every intervalMs, so relative times
// keep counting while a page stays open.
export function useNow(intervalMs = 30_000): number {
  const [now, setNow] = useState(Date.now);
  useEffect(() => {
    const timer = setInterval(() => setNow(Date.now()), intervalMs);
    return () => clearInterval(timer);
  }, [intervalMs]);
  return now;
}

// Ago shows a time relative to now, with the exact local time on hover.
export function Ago({ value, never = "never" }: { value: string | null; never?: string }) {
  const now = useNow();
  if (!value) return <span className="muted">{never}</span>;
  const d = new Date(value);
  const exact = Number.isNaN(d.getTime()) ? value : d.toLocaleString();
  return (
    <time dateTime={value} title={exact}>
      {relativeTime(value, now)}
    </time>
  );
}

// Id shows the start of an identifier, with the whole value on hover. With
// copy set, a button beside it copies the whole value.
export function Id({ value, copy = false }: { value: string; copy?: boolean }) {
  const short = value.length > 13 ? `${value.slice(0, 8)}…` : value;
  if (!copy)
    return (
      <code title={value} className="id">
        {short}
      </code>
    );
  return (
    <span className="id-copy">
      <code title={value} className="id">
        {short}
      </code>
      <CopyButton text={value} label="Copy" ariaLabel={`Copy the ID ${value}`} small />
    </span>
  );
}
