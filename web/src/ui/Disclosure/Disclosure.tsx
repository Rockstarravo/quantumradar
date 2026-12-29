import type { ReactNode } from "react";
import styles from "./Disclosure.module.css";

// Disclosure keeps what few people need behind its title, closed at first.
export function Disclosure({ title, children }: { title: string; children: ReactNode }) {
  return (
    <details className={styles.box}>
      <summary className={styles.title}>{title}</summary>
      <div className={styles.body}>{children}</div>
    </details>
  );
}
