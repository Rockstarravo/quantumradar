import { createContext, useCallback, useContext, useEffect, useRef, useState, type ReactNode } from "react";
import { Icon } from "../Icon/Icon";
import styles from "./Toast.module.css";

// toastMs is how long a toast stays. What it says also stays next to the
// form that caused it, so nothing is lost when it goes.
export const toastMs = 5000;

const ToastContext = createContext<(text: string) => void>(() => undefined);

// useToast returns a function that shows a short confirmation. Outside a
// ToastProvider it does nothing.
export function useToast(): (text: string) => void {
  return useContext(ToastContext);
}

// ToastProvider shows confirmations in one polite live region, newest
// last, each for toastMs. Errors are not toasts: they stay by the form.
export function ToastProvider({ children }: { children: ReactNode }) {
  const [items, setItems] = useState<{ id: number; text: string }[]>([]);
  const next = useRef(0);
  const timers = useRef(new Set<ReturnType<typeof setTimeout>>());
  useEffect(() => {
    const pending = timers.current;
    return () => pending.forEach(clearTimeout);
  }, []);
  const show = useCallback((text: string) => {
    const id = ++next.current;
    setItems((cur) => [...cur.slice(-2), { id, text }]);
    const timer = setTimeout(() => {
      timers.current.delete(timer);
      setItems((cur) => cur.filter((t) => t.id !== id));
    }, toastMs);
    timers.current.add(timer);
  }, []);
  return (
    <ToastContext.Provider value={show}>
      {children}
      <div className={styles.region} role="status" aria-live="polite">
        {items.map((t) => (
          <p key={t.id} className={styles.toast} data-toast>
            <Icon name="circle-check" />
            {t.text}
          </p>
        ))}
      </div>
    </ToastContext.Provider>
  );
}
