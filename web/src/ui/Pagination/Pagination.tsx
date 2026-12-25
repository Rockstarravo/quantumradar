import { ui } from "../../labels";
import { Button } from "../Button/Button";
import styles from "./Pagination.module.css";

// Pagination walks pages one at a time: the server gives a next page, not
// a count of them. Leave out a handler where there is no such page.
export function Pagination({ page, onPrevious, onNext }: { page: number; onPrevious?: () => void; onNext?: () => void }) {
  return (
    <nav className={styles.pages} aria-label={ui.pages}>
      <Button icon="chevron-left" onClick={onPrevious} disabled={!onPrevious}>
        {ui.previous}
      </Button>
      <span>{ui.page(page)}</span>
      <Button icon="chevron-right" onClick={onNext} disabled={!onNext}>
        {ui.next}
      </Button>
    </nav>
  );
}
