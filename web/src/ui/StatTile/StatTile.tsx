import { cx } from "../cx";
import styles from "./StatTile.module.css";

// StatTile is one count and what it counts. With onSelect it is also a
// filter, and pressed says whether that filter is on.
export function StatTile({
  label,
  value,
  help,
  pressed = false,
  onSelect,
}: {
  label: string;
  value: number;
  help?: string;
  pressed?: boolean;
  onSelect?: () => void;
}) {
  const body = (
    <>
      <span className={styles.value}>{value.toLocaleString()}</span>
      <span className={styles.label}>{label}</span>
    </>
  );
  if (!onSelect)
    return (
      <div className={styles.tile} title={help}>
        {body}
      </div>
    );
  return (
    <button type="button" className={cx(styles.tile, styles.press)} aria-pressed={pressed} title={help} onClick={onSelect}>
      {body}
    </button>
  );
}
