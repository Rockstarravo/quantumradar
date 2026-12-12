import { useEffect, useId, useRef, useState, type KeyboardEvent, type ReactNode } from "react";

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
      <button type="button" ref={opener} disabled={disabled} aria-label={ariaLabel} onClick={() => choose(true)}>
        {label}
      </button>
    );
  return (
    <span className="confirm" role="group" aria-labelledby={questionId}>
      <span className="confirm-question" id={questionId}>
        {question}
      </span>{" "}
      <button
        type="button"
        className="danger"
        onKeyDown={onKeyDown}
        disabled={disabled}
        onClick={() => {
          choose(false);
          onConfirm();
        }}
      >
        {action}
      </button>{" "}
      <button type="button" ref={cancel} onKeyDown={onKeyDown} onClick={() => choose(false)}>
        Cancel
      </button>
    </span>
  );
}
