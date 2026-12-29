import type { ReactNode } from "react";
import { ui } from "../../labels";
import { Banner } from "../Banner/Banner";
import { cx } from "../cx";
import { Icon } from "../Icon/Icon";
import { Menu, type MenuItem } from "../Menu/Menu";
import { Skeleton } from "../Skeleton/Skeleton";
import styles from "./Table.module.css";

export interface Column<Row> {
  key: string;
  header: string;
  cell: (row: Row) => ReactNode;
  numeric?: boolean;
  sortable?: boolean;
  // The cell that names the row. It opens the row when the table can.
  heading?: boolean;
}

export interface Sort {
  key: string;
  direction: "ascending" | "descending";
}

// Table shows rows with a sticky header. What it shows without rows is
// always said: loading, an error, or empty with a next step.
export function Table<Row>({
  caption,
  hideCaption = false,
  columns,
  rows,
  rowKey,
  density = "compact",
  sort,
  onSort,
  onOpen,
  actions,
  loading = false,
  error,
  empty,
}: {
  caption: string;
  hideCaption?: boolean;
  columns: Column<Row>[];
  rows: Row[];
  rowKey: (row: Row) => string;
  density?: "compact" | "comfortable";
  sort?: Sort;
  onSort?: (sort: Sort) => void;
  onOpen?: (row: Row) => void;
  actions?: (row: Row) => { label: string; items: MenuItem[] };
  loading?: boolean;
  error?: ReactNode;
  empty: ReactNode;
}) {
  const width = columns.length + (actions ? 1 : 0);
  const instead = error ? <Banner tone="error">{error}</Banner> : loading ? <Skeleton /> : rows.length === 0 ? empty : null;
  return (
    <table className={cx(styles.table, density === "comfortable" && styles.comfortable)} aria-label={hideCaption ? caption : undefined}>
      {!hideCaption && <caption>{caption}</caption>}
      <thead>
        <tr>
          {columns.map((c) => {
            const sorted = sort?.key === c.key ? sort.direction : undefined;
            return (
              <th key={c.key} scope="col" className={cx(c.numeric && styles.numeric)} aria-sort={sorted}>
                {c.sortable && onSort ? (
                  <button
                    type="button"
                    className={styles.sort}
                    onClick={() => onSort({ key: c.key, direction: sorted === "ascending" ? "descending" : "ascending" })}
                  >
                    {c.header}
                    {sorted && <Icon name={sorted === "ascending" ? "chevron-up" : "chevron-down"} />}
                  </button>
                ) : (
                  c.header
                )}
              </th>
            );
          })}
          {actions && <th scope="col" aria-label={ui.actions} />}
        </tr>
      </thead>
      <tbody>
        {instead ? (
          <tr>
            <td colSpan={width} className={styles.state}>
              {instead}
            </td>
          </tr>
        ) : (
          rows.map((row) => {
            const more = actions?.(row);
            return (
              // The keyboard opens a row from the button in its heading cell; a
              // press anywhere else on the row that is not a control does too.
              // oxlint-disable-next-line jsx-a11y/click-events-have-key-events, jsx-a11y/no-noninteractive-element-interactions
              <tr
                key={rowKey(row)}
                className={cx(onOpen && styles.openable)}
                onClick={onOpen && ((e) => !(e.target instanceof Element && e.target.closest("a, button")) && onOpen(row))}
              >
                {columns.map((c) => {
                  const Cell = c.heading ? "th" : "td";
                  return (
                    <Cell
                      key={c.key}
                      scope={c.heading ? "row" : undefined}
                      data-label={c.heading ? undefined : c.header}
                      className={cx(c.numeric && styles.numeric)}
                    >
                      {c.heading && onOpen ? (
                        <button type="button" className={styles.open} onClick={() => onOpen(row)}>
                          {c.cell(row)}
                        </button>
                      ) : (
                        c.cell(row)
                      )}
                    </Cell>
                  );
                })}
                {more && (
                  <td className={styles.actions}>
                    {more.items.length > 0 && <Menu label={more.label} trigger={<Icon name="ellipsis" />} items={more.items} />}
                  </td>
                )}
              </tr>
            );
          })
        )}
      </tbody>
    </table>
  );
}
