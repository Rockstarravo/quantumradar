import type { ReactNode } from "react";
import { cx } from "../cx";
import { Icon, type IconName } from "../Icon/Icon";
import styles from "./StateBadge.module.css";

// State is how something is doing, whatever it is called on its page.
export type State = "ok" | "warn" | "bad" | "running" | "muted";

const icons: Record<State, IconName> = {
  ok: "circle-check",
  warn: "triangle-alert",
  bad: "octagon-x",
  running: "loader-circle",
  muted: "circle-minus",
};

// StateBadge is a word with an icon, so colour is never the only signal.
export function StateBadge({ state, children }: { state: State; children: ReactNode }) {
  return (
    <span className={cx(styles.badge, styles[state])} data-state={state}>
      <Icon name={icons[state]} />
      {children}
    </span>
  );
}
