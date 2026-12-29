// Signing in leaves the console for the identity provider, and the server
// always sends the browser back to "/". The place in the console lives in
// the fragment, which the server never sees, so the console remembers it
// itself: in this tab's session storage, only for the round trip, and only
// if it is a plain console route.

import { sharedText } from "./labels";
import { ButtonLink } from "./ui";

const key = "qr-return";
const maxLength = 512;

// A place is "#/" and a section, an optional ID or step, and an optional
// query of URL-encoded filters. Nothing else is ever stored or followed.
const place = /^#\/[a-z]+(\/[A-Za-z0-9-]+)?(\?[A-Za-z0-9=&%._~*+-]*)?$/;

export function safePlace(hash: string): boolean {
  return hash.length <= maxLength && place.test(hash);
}

// rememberPlace keeps the current place for after sign-in. Storage can be
// unavailable (a private window, a strict policy); then sign-in still
// works and simply lands on Home.
export function rememberPlace(): void {
  try {
    const hash = window.location.hash;
    if (safePlace(hash)) sessionStorage.setItem(key, hash);
    else sessionStorage.removeItem(key);
  } catch {
    // Nothing to remember with.
  }
}

// takePlace returns the remembered place once, then forgets it.
export function takePlace(): string {
  try {
    const hash = sessionStorage.getItem(key) ?? "";
    sessionStorage.removeItem(key);
    return safePlace(hash) ? hash : "";
  } catch {
    return "";
  }
}

export function SignInButton({ label }: { label: string }) {
  return (
    <ButtonLink variant="primary" href="/auth/login" onClick={rememberPlace}>
      {label}
    </ButtonLink>
  );
}

export function SignInLink({ label = sharedText.signInAgain }: { label?: string }) {
  return (
    <a href="/auth/login" onClick={rememberPlace}>
      {label}
    </a>
  );
}
