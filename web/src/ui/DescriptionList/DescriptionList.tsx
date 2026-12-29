import type { ReactNode } from "react";
import styles from "./DescriptionList.module.css";

export interface Fact {
  label: string;
  value: ReactNode;
}

// DescriptionList names facts about one thing. A fact without a value is
// left out.
export function DescriptionList({ facts }: { facts: Fact[] }) {
  return (
    <dl className={styles.list}>
      {facts
        .filter((f) => f.value !== null && f.value !== undefined && f.value !== "")
        .map((f) => (
          <div key={f.label} className={styles.fact}>
            <dt>{f.label}</dt>
            <dd>{f.value}</dd>
          </div>
        ))}
    </dl>
  );
}
