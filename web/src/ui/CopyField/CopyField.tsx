import { CopyButton } from "../CopyButton/CopyButton";
import styles from "./CopyField.module.css";

// middle shortens a long value but keeps both ends, which tell two IDs apart.
export function middle(value: string, keep = 8): string {
  return value.length <= keep * 2 + 1 ? value : `${value.slice(0, keep)}…${value.slice(-keep)}`;
}

// CopyField shows an identifier or hash and copies the whole of it.
export function CopyField({ value, label }: { value: string; label: string }) {
  return (
    <span className={styles.field}>
      <code className={styles.value} title={value}>
        {middle(value)}
      </code>
      <CopyButton text={value} ariaLabel={label} small />
    </span>
  );
}
