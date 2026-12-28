import { createElement } from "react";
import { cx } from "../cx";
import { shapes, type IconName } from "../icons/icons";
import styles from "./Icon.module.css";

export type { IconName };

// Icon draws one vendored Lucide icon in the text's colour. It is hidden
// from screen readers unless label says what it means.
export function Icon({ name, size = 16, label }: { name: IconName; size?: 16 | 20; label?: string }) {
  return (
    <svg
      className={cx(styles.icon, size === 20 && styles.md)}
      viewBox="0 0 24 24"
      fill="none"
      stroke="currentColor"
      strokeWidth="2"
      strokeLinecap="round"
      strokeLinejoin="round"
      data-icon={name}
      {...(label ? { role: "img", "aria-label": label } : { "aria-hidden": true })}
    >
      {shapes[name].map(([tag, attributes]) => createElement(tag, { key: JSON.stringify(attributes), ...attributes }))}
    </svg>
  );
}
