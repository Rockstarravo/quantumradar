import { useCallback, useState } from "react";

// usePager walks keyset pages. The server gives only a next cursor, so the
// cursors of earlier pages are kept to go back.
export function usePager() {
  const [stack, setStack] = useState<(string | undefined)[]>([undefined]);
  const cursor = stack[stack.length - 1];
  return {
    cursor,
    page: stack.length,
    next: (c: string) => setStack((s) => [...s, c]),
    back: () => setStack((s) => (s.length > 1 ? s.slice(0, -1) : s)),
    canGoBack: stack.length > 1,
    reset: useCallback(() => setStack([undefined]), []),
  };
}
