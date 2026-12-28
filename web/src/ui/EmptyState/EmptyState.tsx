import type { ReactNode } from "react";
import { Icon, type IconName } from "../Icon/Icon";
import styles from "./EmptyState.module.css";

// EmptyState says what is missing and offers the next step.
export function EmptyState({ icon = "info", title, children, action }: { icon?: IconName; title: string; children?: ReactNode; action: ReactNode }) {
  return (
    <div className={styles.empty}>
      <Icon name={icon} size={20} />
      <p className={styles.title}>{title}</p>
      {children && <p>{children}</p>}
      {action}
    </div>
  );
}
