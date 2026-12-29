import { useId, type ReactNode, type Ref } from "react";
import { cx } from "../cx";
import styles from "./layout.module.css";

// Step is a token spacing step: 4, 8, 12, 16, 24, 32, 48 or 64 px.
export type Step = "1" | "2" | "3" | "4" | "5" | "6" | "7" | "8";

const gapClass = (gap: Step) => styles[`gap${gap}`];

// Page holds one view: the widest content and the space around it.
export function Page({ children }: { children: ReactNode }) {
  return <div className={styles.page}>{children}</div>;
}

// PageHeader is a page's title, one line about it and its main action.
export function PageHeader({ title, id, description, action }: { title: string; id?: string; description?: ReactNode; action?: ReactNode }) {
  return (
    <div className={styles.header}>
      <div>
        <h1 id={id}>{title}</h1>
        {description && <p className={styles.description}>{description}</p>}
      </div>
      {action}
    </div>
  );
}

// Centered holds the one thing on a page without the frame, such as signing in.
export function Centered({ children }: { children: ReactNode }) {
  return <main className={styles.centered}>{children}</main>;
}

// Section is a titled part of a page, a region named by its heading. Inside
// a drawer or a card, whose title is a level 2, it is a level 3, and a part
// of such a part a level 4.
// headingRef lets a flow move focus to the part it opens.
export function Section({
  title,
  level = 2,
  headingRef,
  children,
}: {
  title: string;
  level?: 2 | 3 | 4;
  headingRef?: Ref<HTMLHeadingElement>;
  children: ReactNode;
}) {
  const id = useId();
  const Heading = `h${level}` as const;
  return (
    <section className={cx(styles.section, level > 2 && styles.part)} aria-labelledby={id}>
      <Heading id={id} ref={headingRef} tabIndex={headingRef ? -1 : undefined}>
        {title}
      </Heading>
      {children}
    </section>
  );
}

// Stack puts its children one under the other.
export function Stack({ gap = "4", children }: { gap?: Step; children: ReactNode }) {
  return <div className={cx(styles.stack, gapClass(gap))}>{children}</div>;
}

// Inline puts its children side by side.
export function Inline({
  gap = "2",
  align = "center",
  wrap = true,
  between = false,
  children,
}: {
  gap?: Step;
  align?: "start" | "center" | "end";
  wrap?: boolean;
  between?: boolean;
  children: ReactNode;
}) {
  return (
    <div className={cx(styles.inline, gapClass(gap), align !== "center" && styles[align], wrap && styles.wrap, between && styles.between)}>
      {children}
    </div>
  );
}

// Grid is 12 columns; each Column says how many it takes.
export function Grid({ gap = "4", children }: { gap?: Step; children: ReactNode }) {
  return <div className={cx(styles.grid, gapClass(gap))}>{children}</div>;
}

export function Column({ span, children }: { span: 3 | 4 | 6 | 8 | 12; children: ReactNode }) {
  return <div className={styles[`span${span}`]}>{children}</div>;
}

// Tiles is a named row of tiles of one width.
export function Tiles({ label, children }: { label: string; children: ReactNode }) {
  return (
    <div className={styles.tiles} role="group" aria-label={label}>
      {children}
    </div>
  );
}

// Toolbar is a named row of filters or actions.
export function Toolbar({ label, children }: { label: string; children: ReactNode }) {
  return (
    <div className={styles.toolbar} role="group" aria-label={label}>
      {children}
    </div>
  );
}

// Split is a list with its detail beside it, or under it when narrow.
export function Split({ children, detail }: { children: ReactNode; detail: ReactNode }) {
  return (
    <div className={styles.split}>
      <div>{children}</div>
      <div>{detail}</div>
    </div>
  );
}
