import type { ReactNode } from "react";
import { cx } from "../cx";
import styles from "./Text.module.css";

// Text is a paragraph. Muted is for what helps but is not the point; live
// text is read out when it changes.
export function Text({ tone = "default", live = false, children }: { tone?: "default" | "muted"; live?: boolean; children: ReactNode }) {
  return (
    <p className={cx(styles.text, tone === "muted" && styles.muted)} role={live ? "status" : undefined}>
      {children}
    </p>
  );
}

// Muted is a few quiet words inside other text, with more on hover.
export function Muted({ help, children }: { help?: string; children: ReactNode }) {
  return (
    <span className={styles.muted} title={help}>
      {children}
    </span>
  );
}

// List is a few points or things, one to a line.
export function List({ label, bullets = false, items }: { label?: string; bullets?: boolean; items: { key: string; body: ReactNode }[] }) {
  return (
    <ul className={cx(styles.list, bullets && styles.bullets)} aria-label={label}>
      {items.map((i) => (
        <li key={i.key}>{i.body}</li>
      ))}
    </ul>
  );
}

// Quote is a source's own words, with where they come from under them.
export function Quote({ words, children }: { words: string; children: ReactNode }) {
  return (
    <div className={styles.quote}>
      <blockquote>{words}</blockquote>
      {children}
    </div>
  );
}
