import type { ReactNode } from "react";
import { cx } from "../cx";
import styles from "./CountList.module.css";

// CountList is a count beside each badge, one to a line, or in one line
// inside a table.
export function CountList({
  label,
  inline = false,
  items,
}: {
  label: string;
  inline?: boolean;
  items: { key: string; count: number; badge: ReactNode; href?: string }[];
}) {
  return (
    <ul className={cx(styles.list, inline && styles.inline)} aria-label={label}>
      {items.map((i) => (
        <li key={i.key}>
          <strong>{i.count.toLocaleString("en")}</strong> {i.href ? <a href={i.href}>{i.badge}</a> : i.badge}
        </li>
      ))}
    </ul>
  );
}
