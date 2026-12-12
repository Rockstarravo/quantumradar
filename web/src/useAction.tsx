import { useRef, useState } from "react";
import { describe, type Ack } from "./api";

export interface Outcome {
  busy: boolean;
  message: string;
  error: string;
}

const idle: Outcome = { busy: false, message: "", error: "" };

// useAction runs one write at a time and keeps what came of it. A second
// click while a write is in flight is ignored, so nothing is sent twice.
export function useAction(): [Outcome, (work: () => Promise<string>) => Promise<boolean>, () => void] {
  const [outcome, setOutcome] = useState<Outcome>(idle);
  const busy = useRef(false);
  const run = async (work: () => Promise<string>) => {
    if (busy.current) return false;
    busy.current = true;
    setOutcome({ busy: true, message: "", error: "" });
    try {
      const message = await work();
      setOutcome({ busy: false, message, error: "" });
      return true;
    } catch (err) {
      setOutcome({ busy: false, message: "", error: describe(err) });
      return false;
    } finally {
      busy.current = false;
    }
  };
  return [outcome, run, () => setOutcome(idle)];
}

// saved words the server's acknowledgement of a write.
export function saved(ack: Ack): string {
  return ack.replayed ? "No change: it was already so." : "Saved.";
}

export function OutcomeLine({ outcome }: { outcome: Outcome }) {
  if (outcome.busy)
    return (
      <p className="muted" role="status">
        Saving…
      </p>
    );
  if (outcome.error)
    return (
      <p className="error" role="alert">
        {outcome.error}
      </p>
    );
  if (outcome.message) return <p role="status">{outcome.message}</p>;
  return null;
}

// words splits a field of tokens separated by commas or spaces.
export function words(s: string): string[] {
  return s.split(/[\s,]+/).filter((w) => w !== "");
}
