import type { ComponentPropsWithRef } from "react";
import { cx } from "../cx";
import { Icon, type IconName } from "../Icon/Icon";
import styles from "./IconButton.module.css";

// IconButton is a button that shows only an icon, so it must be named.
export function IconButton({
  icon,
  label,
  size = "md",
  ...rest
}: { icon: IconName; label: string; size?: "sm" | "md" } & Omit<ComponentPropsWithRef<"button">, "className" | "style" | "children" | "aria-label">) {
  return (
    <button {...rest} type="button" aria-label={label} title={label} className={cx(styles.button, size === "sm" && styles.sm)}>
      <Icon name={icon} size={size === "sm" ? 16 : 20} />
    </button>
  );
}
