import { priorityLabel } from "../../priority";
import { cx } from "../cx";
import { Icon, type IconName } from "../Icon/Icon";
import styles from "./PriorityBadge.module.css";

const icons: Record<string, IconName> = { high: "signal-high", medium: "signal-medium", low: "signal-low", pending: "loader-circle" };

// PriorityBadge says what to fix first: filled, with three, two or one
// bars, or a question mark when it cannot be told.
export function PriorityBadge({ level, help }: { level: string; help?: string }) {
  return (
    <span className={cx(styles.badge, level in icons && styles[level])} data-priority={level} title={help}>
      <Icon name={icons[level] ?? "circle-question-mark"} />
      {priorityLabel(level)}
    </span>
  );
}
