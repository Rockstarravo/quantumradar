import { useId, type ReactNode } from "react";
import styles from "./Field.module.css";

// Hint is the help under a control, tied to it for screen readers.
function Hint({ id, children }: { id: string; children: ReactNode }) {
  return (
    <small id={id} className={styles.hint}>
      {children}
    </small>
  );
}

// Field is a labelled text input with an optional hint and invalid state.
export function Field({
  label,
  value,
  onChange,
  invalid,
  hint,
  type = "text",
  disabled = false,
}: {
  label: string;
  value: string;
  onChange: (v: string) => void;
  invalid?: boolean;
  hint?: string;
  type?: "text" | "time" | "datetime-local";
  disabled?: boolean;
}) {
  const id = useId();
  return (
    <div className={styles.field}>
      <label htmlFor={id}>{label}</label>
      <input
        id={id}
        type={type}
        className={styles.control}
        value={value}
        onChange={(e) => onChange(e.target.value)}
        aria-invalid={invalid ? "true" : undefined}
        aria-describedby={hint ? `${id}-hint` : undefined}
        disabled={disabled}
      />
      {hint && <Hint id={`${id}-hint`}>{hint}</Hint>}
    </div>
  );
}

// SelectField is a labelled choice of one from a short list.
export function SelectField({
  label,
  value,
  options,
  onChange,
  invalid,
  hint,
}: {
  label: string;
  value: string;
  options: { value: string; label: string }[];
  onChange: (v: string) => void;
  invalid?: boolean;
  hint?: string;
}) {
  const id = useId();
  return (
    <div className={styles.field}>
      <label htmlFor={id}>{label}</label>
      <select
        id={id}
        className={styles.control}
        value={value}
        onChange={(e) => onChange(e.target.value)}
        aria-invalid={invalid ? "true" : undefined}
        aria-describedby={hint ? `${id}-hint` : undefined}
      >
        {options.map((o) => (
          <option key={o.value} value={o.value}>
            {o.label}
          </option>
        ))}
      </select>
      {hint && <Hint id={`${id}-hint`}>{hint}</Hint>}
    </div>
  );
}

// CheckField is one thing to tick, with what it means under its name.
export function CheckField({
  label,
  description,
  checked,
  onChange,
}: {
  label: string;
  description?: string;
  checked: boolean;
  onChange: (on: boolean) => void;
}) {
  return (
    <label className={styles.check}>
      <input type="checkbox" checked={checked} onChange={(e) => onChange(e.target.checked)} />
      <span>
        <strong>{label}</strong>
        {description && <small className={styles.hint}>{description}</small>}
      </span>
    </label>
  );
}

// FieldGroup is controls that answer one question together.
export function FieldGroup({ legend, invalid, children }: { legend: string; invalid?: boolean; children: ReactNode }) {
  return (
    <fieldset className={styles.group} aria-invalid={invalid ? "true" : undefined}>
      <legend>{legend}</legend>
      {children}
    </fieldset>
  );
}
