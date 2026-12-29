import styles from "./Progress.module.css";

// Progress says how far something is. Without a value it is under way with
// no known end.
export function Progress({ text, value, max }: { text: string; value?: number; max?: number }) {
  return (
    <span className={styles.progress}>
      <progress className={styles.bar} aria-label={text} value={value} max={max} />
      <span>{text}</span>
    </span>
  );
}
