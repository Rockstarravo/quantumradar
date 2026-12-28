import { useEffect, useId, useRef, type ReactNode } from "react";
import { ui } from "../../labels";
import { IconButton } from "../IconButton/IconButton";
import styles from "./Drawer.module.css";

const focusable =
  'a[href], button:not([disabled]), input:not([disabled]), select:not([disabled]), textarea:not([disabled]), summary, [tabindex]:not([tabindex="-1"])';

// Drawer is a modal side panel. It moves focus to its heading when it
// opens, keeps Tab inside, closes on Escape or a click outside, and gives
// focus back to whatever opened it.
export function Drawer({ title, onClose, children }: { title: ReactNode; onClose: () => void; children: ReactNode }) {
  const id = useId();
  const panel = useRef<HTMLDivElement>(null);
  const heading = useRef<HTMLHeadingElement>(null);
  const close = useRef(onClose);
  close.current = onClose;

  useEffect(() => {
    const opener = document.activeElement instanceof HTMLElement ? document.activeElement : null;
    heading.current?.focus();
    // The page behind does not scroll while the drawer is open.
    const locked = String(styles.locked);
    document.body.classList.add(locked);
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape") {
        e.preventDefault();
        close.current();
        return;
      }
      if (e.key !== "Tab" || !panel.current) return;
      const items = [...panel.current.querySelectorAll<HTMLElement>(focusable)].filter(
        // What is inside a closed details cannot take focus; its summary can.
        (el) => el.tagName === "SUMMARY" || !el.closest("details:not([open])"),
      );
      // The Close button is always there, so there is a first and a last.
      const first = items[0] as HTMLElement;
      const last = items[items.length - 1] as HTMLElement;
      // Focus left the drawer, say because the control holding it was
      // removed: bring it back rather than let Tab reach the page behind.
      if (!panel.current.contains(document.activeElement)) {
        e.preventDefault();
        (e.shiftKey ? last : first).focus();
        return;
      }
      if (e.shiftKey && (document.activeElement === first || document.activeElement === heading.current)) {
        e.preventDefault();
        last.focus();
      } else if (!e.shiftKey && document.activeElement === last) {
        e.preventDefault();
        first.focus();
      }
    };
    document.addEventListener("keydown", onKey);
    return () => {
      document.removeEventListener("keydown", onKey);
      document.body.classList.remove(locked);
      if (opener?.isConnected) opener.focus();
    };
  }, []);

  return (
    <div className={styles.backdrop} data-backdrop role="presentation" onMouseDown={(e) => e.target === e.currentTarget && onClose()}>
      <div className={styles.drawer} role="dialog" aria-modal="true" aria-labelledby={id} ref={panel}>
        <div className={styles.head}>
          <h2 id={id} tabIndex={-1} ref={heading}>
            {title}
          </h2>
          <IconButton icon="x" label={ui.close} onClick={onClose} />
        </div>
        {children}
      </div>
    </div>
  );
}
