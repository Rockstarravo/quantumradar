import { ui } from "../../labels";
import { Button } from "../Button/Button";
import { cx } from "../cx";
import { FilterChip } from "../FilterChip/FilterChip";
import styles from "./FilterBar.module.css";

export interface FilterSelect {
  label: string;
  value: string;
  options: { value: string; label: string }[];
  onChange: (value: string) => void;
}

const none: { label: string; value: string; onRemove: () => void }[] = [];

// FilterBar is one row of filters with the active ones under it as chips.
export function FilterBar({
  label,
  search,
  selects,
  active = none,
  onClear,
}: {
  label: string;
  search?: { label: string; value: string; placeholder?: string; onChange: (value: string) => void };
  selects: FilterSelect[];
  active?: { label: string; value: string; onRemove: () => void }[];
  onClear: () => void;
}) {
  return (
    <div className={styles.bar} role="search" aria-label={label}>
      {search && (
        <label className={styles.field}>
          {search.label}
          <input
            type="search"
            className={cx(styles.control, styles.search)}
            value={search.value}
            placeholder={search.placeholder}
            maxLength={100}
            onChange={(e) => search.onChange(e.target.value)}
          />
        </label>
      )}
      {selects.map((s) => (
        <label key={s.label} className={styles.field}>
          {s.label}
          <select className={styles.control} value={s.value} onChange={(e) => s.onChange(e.target.value)}>
            {s.options.map((o) => (
              <option key={o.value} value={o.value}>
                {o.label}
              </option>
            ))}
          </select>
        </label>
      ))}
      {active.length > 0 && (
        <div className={styles.chips} role="group" aria-label={ui.activeFilters}>
          {active.map((f) => (
            <FilterChip key={f.label} {...f} />
          ))}
          <Button variant="quiet" size="sm" onClick={onClear}>
            {ui.clearFilters}
          </Button>
        </div>
      )}
    </div>
  );
}
