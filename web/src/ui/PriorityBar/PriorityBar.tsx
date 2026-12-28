import { cx } from "../cx";
import styles from "./PriorityBar.module.css";

// PriorityBar shows how findings split by priority, as parts of one bar.
// The counts beside it say the same in words, so it is hidden from screen
// readers. Its widths are SVG attributes: the CSP allows no inline style.
export function PriorityBar({ counts }: { counts: { key: string; count: number }[] }) {
  const total = counts.reduce((n, c) => n + c.count, 0);
  const share = (part: { count: number }[]) => (part.reduce((n, c) => n + c.count, 0) / total) * 100;
  return (
    <svg className={styles.bar} viewBox="0 0 100 8" preserveAspectRatio="none" aria-hidden="true">
      {counts.map(
        (c, i) =>
          c.count > 0 && (
            <rect
              key={c.key}
              className={cx(styles.part, styles[c.key])}
              data-part={c.key}
              x={share(counts.slice(0, i))}
              y="0"
              width={share([c])}
              height="8"
            />
          ),
      )}
    </svg>
  );
}
