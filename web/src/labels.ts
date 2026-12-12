// Plain words for the server's codes. Unknown codes are shown as they are,
// so a newer server never makes the console hide anything.

import { detectorLabel as hostDetectorLabel, hostDetectors } from "./hostScope";

const kinds: Record<string, string> = {
  certificate: "Certificate",
  public_key: "Public key",
  package: "Installed package",
  library: "Program using a crypto library",
  config: "Configuration setting",
  source: "Source code",
  manifest: "Dependency manifest",
};

export function kindLabel(kind: string): string {
  return kinds[kind] ?? kind;
}

const sourceDetectors: Record<string, string> = {
  "go-stdlib": "Go crypto calls",
  "java-api": "Java crypto calls",
  "python-api": "Python crypto calls",
  "dependency-manifest": "Crypto dependencies",
  "source-config": "Crypto settings in code",
  "proc-maps": "Running programs",
};

export function detectorLabel(detector: string): string {
  if (hostDetectors.some((d) => d.id === detector)) return hostDetectorLabel(detector);
  return sourceDetectors[detector] ?? detector;
}

const states: Record<string, string> = {
  new: "New",
  changed: "Changed",
  present: "Present",
  stale: "Not seen recently",
  confirmed_removed: "Removed",
};

export function stateLabel(state: string): string {
  return states[state] ?? state;
}

const concerns: Record<string, string> = {
  weak_key: "Weak key",
  legacy_algorithm: "Legacy algorithm",
};

export function concernLabel(concern: string): string {
  return concerns[concern] ?? concern;
}

// What each concern means, for tooltips and the details drawer.
export const concernHelp: Record<string, string> = {
  weak_key: "An RSA, DSA or Diffie-Hellman key under 2048 bits, or an elliptic-curve key under 224 bits.",
  legacy_algorithm: "MD5, SHA-1, DES, triple DES, RC2 or RC4: no longer considered safe.",
};
