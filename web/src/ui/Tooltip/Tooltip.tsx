import { useId, useState, type KeyboardEvent, type ReactNode } from "react";
import styles from "./Tooltip.module.css";

// Tooltip explains the control it wraps, on hover and on focus. It stays
// while the pointer is on it and Escape hides it (WCAG 1.4.13). The control
// takes the props it is given, so a screen reader reads the text too.
export function Tooltip({ text, children }: { text: string; children: (props: { "aria-describedby": string }) => ReactNode }) {
  const id = useId();
  const [open, setOpen] = useState(false);
  const onKeyDown = (e: KeyboardEvent) => {
    if (e.key !== "Escape" || !open) return;
    e.stopPropagation();
    setOpen(false);
  };
  return (
    <span
      className={styles.anchor}
      role="presentation"
      onMouseEnter={() => setOpen(true)}
      onMouseLeave={() => setOpen(false)}
      onFocus={() => setOpen(true)}
      onBlur={() => setOpen(false)}
      onKeyDown={onKeyDown}
    >
      {children({ "aria-describedby": id })}
      <span className={styles.tip} role="tooltip" id={id} hidden={!open}>
        {text}
      </span>
    </span>
  );
}
