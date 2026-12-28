import { useEffect, useId, useRef, useState, type KeyboardEvent, type ReactNode } from "react";
import { Icon, type IconName } from "../Icon/Icon";
import styles from "./Menu.module.css";

// A menu item goes somewhere or does something.
export type MenuItem = { label: string; icon?: IconName } & ({ href: string; onSelect?: never } | { onSelect: () => void; href?: never });

// Menu is a button that shows a short list of links and actions. Escape,
// a choice or a press outside closes it; Escape gives focus back to the
// button. It is a disclosure, so Tab walks its items like any others.
export function Menu({ label, trigger, items }: { label?: string; trigger: ReactNode; items: MenuItem[] }) {
  const [open, setOpen] = useState(false);
  const id = useId();
  const root = useRef<HTMLDivElement>(null);
  const button = useRef<HTMLButtonElement>(null);
  useEffect(() => {
    if (!open) return;
    const outside = (e: Event) => {
      if (e.target instanceof Node && !root.current?.contains(e.target)) setOpen(false);
    };
    document.addEventListener("mousedown", outside);
    document.addEventListener("focusin", outside);
    return () => {
      document.removeEventListener("mousedown", outside);
      document.removeEventListener("focusin", outside);
    };
  }, [open]);
  const onKeyDown = (e: KeyboardEvent) => {
    if (e.key !== "Escape" || !open) return;
    // Escape belongs to this menu, not to a drawer around it.
    e.stopPropagation();
    setOpen(false);
    button.current?.focus();
  };
  return (
    <div className={styles.menu} ref={root} role="presentation" onKeyDown={onKeyDown}>
      <button
        type="button"
        ref={button}
        className={styles.trigger}
        aria-label={label}
        aria-expanded={open}
        aria-controls={open ? id : undefined}
        onClick={() => setOpen(!open)}
      >
        {trigger}
      </button>
      {open && (
        <ul className={styles.list} id={id}>
          {items.map((item) => {
            const body = (
              <>
                {item.icon && <Icon name={item.icon} />}
                {item.label}
              </>
            );
            return (
              <li key={item.label}>
                {item.href === undefined ? (
                  <button
                    type="button"
                    className={styles.item}
                    onClick={() => {
                      setOpen(false);
                      // The item goes away: what it opens gives focus back here.
                      button.current?.focus();
                      item.onSelect();
                    }}
                  >
                    {body}
                  </button>
                ) : (
                  <a className={styles.item} href={item.href} onClick={() => setOpen(false)}>
                    {body}
                  </a>
                )}
              </li>
            );
          })}
        </ul>
      )}
    </div>
  );
}
