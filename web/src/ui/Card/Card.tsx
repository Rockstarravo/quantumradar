import { useId, type ReactNode } from "react";
import styles from "./Card.module.css";

// Card groups one subject under its title.
export function Card({ title, id: given, action, children }: { title: string; id?: string; action?: ReactNode; children: ReactNode }) {
  const own = useId();
  const id = given ?? own;
  return (
    <section className={styles.card} aria-labelledby={id}>
      <div className={styles.head}>
        <h2 id={id}>{title}</h2>
        {action}
      </div>
      {children}
    </section>
  );
}
