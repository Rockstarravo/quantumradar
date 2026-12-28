import type { ReactNode } from "react";
import { CopyButton } from "../CopyButton/CopyButton";
import styles from "./CodeBlock.module.css";

// CodeBlock is a command or a file to copy as it is.
export function CodeBlock({ title, label, text, copyLabel }: { title: ReactNode; label: string; text: string; copyLabel?: string }) {
  return (
    <div>
      <div className={styles.head}>
        <span>{title}</span>
        <CopyButton text={text} label={copyLabel} />
      </div>
      {/* Focusable, so a keyboard can scroll a line wider than the block. */}
      <pre className={styles.code} role="region" aria-label={label} tabIndex={0}>
        {text}
      </pre>
    </div>
  );
}

// Command is one short command inside other text, with a button to copy it.
export function Command({ text, label }: { text: string; label: string }) {
  return (
    <span className={styles.command}>
      <code>{text}</code>
      <CopyButton text={text} ariaLabel={label} small />
    </span>
  );
}
