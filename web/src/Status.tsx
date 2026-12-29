import { useEffect, useState } from "react";
import { ApiError, describe } from "./api";
import { sharedText } from "./labels";
import { SignInLink } from "./signin";
import { Banner, Button, Muted, Skeleton } from "./ui";
import type { Load } from "./useLoad";

// Status renders the loading and error states of a Load, or nothing once
// it has a value. Loading shows placeholder lines, which fade in only after
// a moment so a quick answer does not flash them.
export function Status<T>({ load, retry }: { load: Load<T>; retry?: () => void }) {
  if (load.state === "loading") return <Skeleton />;
  if (load.state === "error") {
    const signedOut = load.error instanceof ApiError && load.error.status === 401;
    return (
      <Banner tone="error" action={signedOut ? <SignInLink /> : retry && <Button onClick={retry}>{sharedText.tryAgain}</Button>}>
        {describe(load.error)}
      </Banner>
    );
  }
  return null;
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
export function Ago({ value, never = sharedText.never }: { value: string | null; never?: string }) {
  const now = useNow();
  if (!value) return <Muted>{never}</Muted>;
  const d = new Date(value);
  const exact = Number.isNaN(d.getTime()) ? value : d.toLocaleString();
  return (
    <time dateTime={value} title={exact}>
      {relativeTime(value, now)}
    </time>
  );
}
