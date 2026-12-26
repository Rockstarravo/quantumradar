import { ui } from "../../labels";
import styles from "./Skeleton.module.css";

// Skeleton holds the place of what is loading and says so once.
export function Skeleton({ lines = 3 }: { lines?: number }) {
  return (
    <div className={styles.skeleton} role="status">
      <span className={styles.words}>{ui.loading}</span>
      {Array.from({ length: lines }, (_, i) => (
        <span key={i} className={styles.line} aria-hidden="true" data-skeleton />
      ))}
    </div>
  );
}
