import type { ReactNode } from "react";
import { ratingLabel } from "../../labels";
import { cx } from "../cx";
import styles from "./RatingBadge.module.css";

const known = new Set(["broken", "disallowed", "deprecated", "acceptable"]);

// RatingBadge says what a standard says: an outline, the word and the
// source ("Disallowed · NIST"). A rating this console does not know shows
// the server's own word. children replaces the words where a list already
// names the source.
export function RatingBadge({ rating, source, help, children }: { rating: string; source?: string; help?: string; children?: ReactNode }) {
  return (
    <span className={cx(styles.badge, known.has(rating) ? styles[rating] : styles.unknown)} data-rating={rating} title={help}>
      {children ?? (source ? `${ratingLabel(rating)} · ${source}` : ratingLabel(rating))}
    </span>
  );
}
