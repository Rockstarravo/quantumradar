import { useEffect, useState } from "react";

// CopyButton puts text on the clipboard and says so until the text changes.
export function CopyButton({ text, label = "Copy", disabled }: { text: string; label?: string; disabled?: boolean }) {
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
    <button type="button" onClick={copy} disabled={disabled}>
      {copied ? "Copied" : label}
    </button>
  );
}
