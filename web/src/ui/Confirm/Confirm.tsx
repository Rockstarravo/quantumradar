import { useEffect, useId, useRef, useState, type KeyboardEvent, type ReactNode } from "react";
import { ui } from "../../labels";
import { Button } from "../Button/Button";
import styles from "./Confirm.module.css";

// Confirm is a button for an action that cannot be undone. The first press
// only asks; the action runs after a second, explicit press. While asking,
// focus rests on Cancel, so a repeated press or Enter does nothing harmful,
// and Escape or Cancel puts focus back on the original button.
export function Confirm({
  label,
  ariaLabel,
  question,
  action,
  disabled = false,
  onConfirm,
}: {
  label: string;
  ariaLabel?: string;
  question: ReactNode;
  action: string;
  disabled?: boolean;
  onConfirm: () => void;
}) {
  const [asking, setAsking] = useState(false);
  // The question names the group, so it is read out when focus lands on Cancel.
  const questionId = useId();
  const opener = useRef<HTMLButtonElement>(null);
  const cancel = useRef<HTMLButtonElement>(null);
  // Focus moves only after a choice, not on the first render.
  const moved = useRef(false);
  useEffect(() => {
    if (!moved.current) return;
    (asking ? cancel : opener).current?.focus();
  }, [asking]);
  const choose = (next: boolean) => {
    moved.current = true;
    setAsking(next);
  };
  const onKeyDown = (e: KeyboardEvent) => {
    if (e.key !== "Escape") return;
    // Escape belongs to this question, not to a drawer around it.
    e.stopPropagation();
    choose(false);
  };
  if (!asking)
    return (
      <Button size="sm" ref={opener} disabled={disabled} aria-label={ariaLabel} onClick={() => choose(true)}>
        {label}
      </Button>
    );
  return (
    <span className={styles.confirm} role="group" aria-labelledby={questionId}>
      <span id={questionId}>{question}</span>{" "}
      <Button
        variant="danger"
        size="sm"
        onKeyDown={onKeyDown}
        disabled={disabled}
        onClick={() => {
          choose(false);
          onConfirm();
        }}
      >
        {action}
      </Button>{" "}
      <Button size="sm" ref={cancel} onKeyDown={onKeyDown} onClick={() => choose(false)}>
        {ui.cancel}
      </Button>
    </span>
  );
}
