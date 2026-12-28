import type { ComponentPropsWithRef, ReactNode } from "react";
import { cx } from "../cx";
import { Icon, type IconName } from "../Icon/Icon";
import styles from "./Button.module.css";

export type ButtonVariant = "primary" | "secondary" | "quiet" | "danger";
export type ButtonSize = "sm" | "md";

interface Look {
  variant?: ButtonVariant;
  size?: ButtonSize;
  icon?: IconName;
  children: ReactNode;
}

const look = (variant: ButtonVariant, size: ButtonSize) => cx(styles.button, variant !== "secondary" && styles[variant], size === "sm" && styles.sm);

// Button does something on this page. It never submits a form unless type
// says so.
export function Button({
  variant = "secondary",
  size = "md",
  icon,
  type = "button",
  children,
  ...rest
}: Look & Omit<ComponentPropsWithRef<"button">, "className" | "style">) {
  return (
    <button {...rest} type={type} className={look(variant, size)}>
      {icon && <Icon name={icon} />}
      {children}
    </button>
  );
}

// ButtonLink goes somewhere and looks like a button.
export function ButtonLink({
  variant = "secondary",
  size = "md",
  icon,
  children,
  ...rest
}: Look & { href: string } & Omit<ComponentPropsWithRef<"a">, "className" | "style">) {
  return (
    <a {...rest} className={look(variant, size)}>
      {icon && <Icon name={icon} />}
      {children}
    </a>
  );
}
