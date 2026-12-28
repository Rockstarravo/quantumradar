import type { ReactNode } from "react";
import { ui } from "../../labels";
import { cx } from "../cx";
import { Icon } from "../Icon/Icon";
import styles from "./Steps.module.css";

// Steps names the steps of a flow in one row and marks where it is.
export function Steps({ label, titles, current }: { label: string; titles: string[]; current: number }) {
  return (
    <ol className={styles.steps} aria-label={label}>
      {titles.map((t, i) => (
        <li key={t} className={cx(i < current && styles.done, i === current && styles.current)} aria-current={i === current ? "step" : undefined}>
          {i < current && <Icon name="check" />}
          {t}
        </li>
      ))}
    </ol>
  );
}

export interface Task {
  key: string;
  title: string;
  done: boolean;
  // What doing it means, shown until it is done.
  detail: string;
}

// Checklist is things to do in order. The first one not done is the next
// step, and only it has an action.
export function Checklist({ label, tasks, action }: { label: string; tasks: Task[]; action: (key: string) => ReactNode }) {
  const next = tasks.find((t) => !t.done);
  return (
    <ol className={styles.checklist} aria-label={label}>
      {tasks.map((t) => (
        <li key={t.key} aria-current={t === next ? "step" : undefined}>
          <Icon name={t.done ? "circle-check" : t === next ? "chevron-right" : "circle-minus"} size={20} />
          <div className={styles.task}>
            <span>
              <strong>{t.title}</strong> <span className={styles.state}>{t.done ? ui.stepDone : t === next ? ui.stepNext : ui.stepToDo}</span>
            </span>
            {!t.done && <span>{t.detail}</span>}
            {t === next && action(t.key)}
          </div>
        </li>
      ))}
    </ol>
  );
}
