import { ui } from "../../labels";
import { Icon } from "../Icon/Icon";
import styles from "./FilterChip.module.css";

// FilterChip is one active filter, by name. Pressing it removes the filter.
export function FilterChip({ label, value, onRemove }: { label: string; value: string; onRemove: () => void }) {
  return (
    <button type="button" className={styles.chip} aria-label={ui.removeFilter(label, value)} onClick={onRemove}>
      {`${label}: ${value}`}
      <Icon name="x" />
    </button>
  );
}
