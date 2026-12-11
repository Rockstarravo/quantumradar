import { describe } from "./api";
import type { Load } from "./useLoad";

// Status renders the loading and error states of a Load, or nothing once
// it has a value.
export function Status<T>({ load, retry }: { load: Load<T>; retry?: () => void }) {
  if (load.state === "loading")
    return (
      <p className="muted" role="status">
        Loading…
      </p>
    );
  if (load.state === "error") {
    return (
      <p className="error" role="alert">
        {describe(load.error)}{" "}
        {retry && (
          <button type="button" onClick={retry}>
            Try again
          </button>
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

// Id shows the start of an identifier, with the whole value on hover and
// for copying.
export function Id({ value }: { value: string }) {
  return (
    <code title={value} className="id">
      {value.length > 13 ? `${value.slice(0, 8)}…` : value}
    </code>
  );
}
