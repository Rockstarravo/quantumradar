import { useEffect, useState } from "react";
import { ui } from "../../labels";
import { Button } from "../Button/Button";

// CopyButton puts text on the clipboard and says so until the text changes.
export function CopyButton({
  text,
  label = ui.copy,
  disabled,
  ariaLabel,
  small = false,
}: {
  text: string;
  label?: string;
  disabled?: boolean;
  ariaLabel?: string;
  small?: boolean;
}) {
  const [copied, setCopied] = useState(false);
  useEffect(() => setCopied(false), [text]);
  const copy = async () => {
    try {
      await navigator.clipboard.writeText(text);
      setCopied(true);
    } catch {
      setCopied(false);
    }
  };
  return (
    <Button
      size={small ? "sm" : "md"}
      icon={copied ? "check" : "copy"}
      onClick={copy}
      disabled={disabled}
      aria-label={copied ? undefined : ariaLabel}
    >
      {copied ? ui.copied : label}
    </Button>
  );
}
