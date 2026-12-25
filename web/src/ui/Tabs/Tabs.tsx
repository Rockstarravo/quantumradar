import { useId, useRef, type KeyboardEvent, type ReactNode } from "react";
import styles from "./Tabs.module.css";

export interface Tab {
  key: string;
  label: string;
  content: ReactNode;
  disabled?: boolean;
}

// Tabs shows one of a few views of the same thing. Arrow keys, Home and
// End move between tabs, as WAI-ARIA describes.
export function Tabs({ label, tabs, current, onChange }: { label: string; tabs: Tab[]; current: string; onChange: (key: string) => void }) {
  const id = useId();
  const list = useRef<HTMLDivElement>(null);
  const usable = tabs.filter((t) => !t.disabled);
  const shown = tabs.find((t) => t.key === current);
  const onKeyDown = (e: KeyboardEvent) => {
    const at = usable.findIndex((t) => t.key === current);
    const to = { ArrowRight: at + 1, ArrowLeft: at - 1, Home: 0, End: -1 }[e.key];
    const next = to === undefined ? undefined : usable.at(to % usable.length);
    if (!next) return;
    e.preventDefault();
    onChange(next.key);
    list.current?.querySelector<HTMLElement>(`[data-tab="${next.key}"]`)?.focus();
  };
  return (
    <div>
      <div className={styles.list} role="tablist" aria-label={label} tabIndex={-1} ref={list} onKeyDown={onKeyDown}>
        {tabs.map((t) => (
          <button
            key={t.key}
            type="button"
            role="tab"
            id={`${id}-${t.key}`}
            data-tab={t.key}
            className={styles.tab}
            aria-selected={t.key === current}
            aria-controls={t.key === current ? `${id}-panel` : undefined}
            tabIndex={t.key === current ? 0 : -1}
            disabled={t.disabled}
            onClick={() => onChange(t.key)}
          >
            {t.label}
          </button>
        ))}
      </div>
      <div className={styles.panel} role="tabpanel" id={`${id}-panel`} aria-labelledby={`${id}-${current}`} tabIndex={0}>
        {shown?.content}
      </div>
    </div>
  );
}
