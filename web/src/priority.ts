// Plain words for an assessment: its priority, the reasons behind it, what
// to move to and by when. Every text here restates the rules
// (internal/knowledge) and the ranking policy (internal/assessment); a code
// this console does not know is shown as it is, so a newer server never
// makes the console hide anything.

import type { Assessment, HostContext, Recommendation } from "./api";

// algorithmLabel is an algorithm's one display name. Tools write a protocol
// version in many ways (TLSv1, TLSV1, TLSv1.0); the console writes TLS 1.0.
// Every other name is shown as it was found.
export function algorithmLabel(name: string): string {
  const m = /^(TLS|SSL|DTLS)\s?v?(\d)(?:\.(\d))?$/i.exec(name);
  return m ? `${String(m[1]).toUpperCase()} ${m[2]}.${m[3] ?? "0"}` : name;
}

export const priorityOrder = ["high", "medium", "low", "unknown"] as const;

// pending is a filter and summary key: findings not ranked yet.
export const pending = "pending";

const priorities: Record<string, string> = {
  high: "High",
  medium: "Medium",
  low: "Low",
  unknown: "Unknown",
  [pending]: "Not ranked yet",
};

export function priorityLabel(p: string): string {
  return priorities[p] ?? p;
}

// A protocol version alone is Low, but it says nothing of the keys the
// protocol uses: its tooltip stays neutral.
const versionOnlyHelp = "Low: the version alone shows no quantum risk, but it is not a sign of safety. Check the key exchange and authentication.";

// priorityHelpFor is the tooltip for one assessment's priority.
export function priorityHelpFor(a: Assessment): string {
  if (a.reasonCodes.includes("version_recorded_needs_verification")) return versionOnlyHelp;
  return priorityHelp[a.priority] ?? a.priority;
}

// quantumSafe says whether a finding needs no fix: it is Low because it is
// not quantum-vulnerable. A protocol version alone is Low too, but that is
// no sign of safety; nor is a finding that is unknown or not ranked yet.
export function quantumSafe(a: Assessment | null): boolean {
  return a?.priority === "low" && a.reasonCodes.includes("not_quantum_vulnerable");
}

// The ranking policy's own reasons, one per assessment, listed first.
const policyReasons = new Set([
  "weak_today",
  "recorded_traffic_decryptable_later",
  "forgeable_on_critical_internet_host",
  "quantum_vulnerable_signature",
  "quantum_vulnerable_short_lived_secret",
  "quantum_vulnerable_other_use",
  "not_quantum_vulnerable",
  "version_recorded_needs_verification",
  "not_enough_to_rank",
]);

// What a source does to an algorithm it rates weak today.
const weakVerbs: Record<string, string> = { deprecated: "deprecates it", disallowed: "disallows it", broken: "rates it broken" };

// priorityReason says why this assessment has its priority, from the
// ranking policy's reason for it, so it never offers two reasons where one
// applies. authority names the source that set the headline rating, if any.
// Without a policy reason it falls back to what the priority means.
export function priorityReason(a: Assessment, authority: string): string {
  const code = a.reasonCodes.find((r) => policyReasons.has(r));
  if (!code) return priorityHelp[a.priority] ?? a.priority;
  if (code === "version_recorded_needs_verification") return versionOnlyHelp;
  const label = priorityLabel(a.priority);
  const verb = weakVerbs[a.classical];
  if (code === "weak_today" && verb) return `${label}: ${authority || "a source"} ${verb} today.`;
  return `${label}: ${reasonText(code)}`;
}

// keySizeText says the key size assessed, and where it came from.
export function keySizeText(bits: number, fromName: boolean): string {
  return `${bits} bits${fromName ? ", as the algorithm's name states" : ""}`;
}

// What each priority asks of the reader, for tooltips and cards.
export const priorityHelp: Record<string, string> = {
  high: "Move first: weak today, or open to a quantum computer where it matters most.",
  medium: "Open to a quantum computer: plan the move.",
  low: "Not open to a quantum computer under current NIST standards.",
  unknown: "Not enough is known to rank it. It is shown, never counted as safe.",
  [pending]: "The worker has not ranked it yet. This takes moments after a scan.",
};

const exposures: Record<string, string> = {
  vulnerable: "Vulnerable to a quantum computer",
  resistant: "Resistant under current NIST standards",
  not_applicable: "Quantum risk does not apply to this evidence on its own",
  unknown: "Not known",
};

export function exposureLabel(e: string): string {
  return exposures[e] ?? e;
}

const classicals: Record<string, string> = {
  acceptable: "Acceptable today",
  deprecated: "Deprecated today",
  disallowed: "Disallowed today",
  broken: "Broken today",
  unknown: "Not known",
};

export function classicalLabel(c: string): string {
  return classicals[c] ?? c;
}

const purposes: Record<string, string> = {
  signature: "signatures",
  signature_generation: "signing",
  signature_verification: "checking signatures",
  decryption: "decryption only",
  key_transport: "key transport",
  key_establishment: "key exchange",
  key_exchange: "key exchange",
  authentication: "authentication",
  encryption: "encryption",
  hashing: "hashing",
  protocol: "a protocol",
  other: "a use that is not known",
  unknown: "a use that is not known",
};

export function purposeLabel(p: string): string {
  return purposes[p] ?? p;
}

// Reasons, from the ranking policy first, then from the rules.
const reasons: Record<string, string> = {
  weak_today: "Weak today: a source already deprecates, disallows or rates it broken, quantum computer or not.",
  recorded_traffic_decryptable_later:
    "Its data must stay secret 5 years or more, so traffic recorded today could be decrypted once a quantum computer exists.",
  forgeable_on_critical_internet_host: "A quantum computer could forge its signatures, on a critical host the internet can reach.",
  quantum_vulnerable_signature: "A quantum computer could forge its signatures.",
  quantum_vulnerable_short_lived_secret: "A quantum computer could break its key exchange; the data must stay secret under 5 years.",
  quantum_vulnerable_other_use: "Vulnerable to a quantum computer, for a use that is not known.",
  not_quantum_vulnerable: "This evidence alone does not establish quantum risk for the service.",
  not_enough_to_rank: "Not enough is known to rank it.",
  version_recorded_needs_verification: "Version recorded. Key exchange and authentication still need verification.",
  key_size_conflict: "The key size given differs from the size the algorithm's name states, so it is not rated.",
  unsupported_key_size: "The key size is not one this algorithm has, so it is not rated.",
  unrecognized_purpose: "The use reported is not one the rules know, so it is not rated.",
  no_advice_for_purpose: "The rules hold no advice for this use; what the key is really used for is needed.",
  shor_factoring: "Shor's algorithm on a quantum computer breaks RSA.",
  shor_discrete_log: "Shor's algorithm on a quantum computer breaks discrete-logarithm and elliptic-curve keys.",
  transition_by_2035: "NIST plans to retire it by 2035 (IR 8547).",
  deprecated_after_2030: "NIST deprecates it after 2030 and disallows it after 2035 (IR 8547).",
  weak_key_size: "The key is shorter than NIST allows today.",
  key_too_short: "Its key is too short to be safe today.",
  legacy_algorithm: "A legacy algorithm: MD5, SHA-1, DES, triple DES, RC2 or RC4.",
  collision_attacks: "Practical collision attacks are known.",
  disallowed_for_encryption: "NIST disallows it for encryption.",
  disallowed_after_2030: "NIST disallows it after 2030.",
  security_strength_112: "It gives 112 bits of security, below what NIST asks for after 2030.",
  dsa_signing_withdrawn: "NIST withdrew DSA for new signatures.",
  deprecated_protocol_version: "An old protocol version that should no longer be used.",
  protocol_version_informational: "Version recorded. Verify the negotiated key exchange and authentication separately.",
  protocol_version_unknown: "The protocol version is not known.",
  hash_no_transition: "No change is needed for this hash (IR 8547).",
  symmetric_no_transition: "No change is needed for this cipher at this strength (IR 8547).",
  not_covered_by_nist: "Not covered by NIST's publications.",
  ietf_rfc_8439: "The IETF specifies it for its protocols (RFC 8439); NIST does not rate it.",
  no_source_rates_it: "None of the sources used rates this algorithm.",
  use_unknown: "How it is used is not known, and the sources rate it by use.",
  direction_of_use_unknown: "Whether it signs or checks signatures is not known, and NIST rates the two differently.",
  legacy_use_decryption_only: "Allowed only to decrypt existing data (legacy use).",
  nist_pqc_standard: "A NIST post-quantum standard.",
  hybrid_pq_key_exchange: "A hybrid key exchange that includes a NIST post-quantum algorithm.",
  hybrid_non_nist_pq: "A hybrid key exchange whose post-quantum half is not a NIST standard.",
  stateful_hash_signature: "A stateful hash-based signature that NIST approves, with care over its state.",
  library_presence_only: "A crypto library is present; what it is used for is not known.",
  unrecognized_key_algorithm: "The certificate's key algorithm is not recognized.",
  no_algorithm_or_library: "The evidence names no algorithm or library.",
  unrecognized_algorithm: "The algorithm is not in the rules.",
  unrecognized_library: "The library is not in the rules.",
  no_rule_for_these_facts: "No rule covers these facts.",
};

export function reasonText(code: string): string {
  return reasons[code] ?? code;
}

// Facts that were assumed or are missing, as the reader would name them.
const facts: Record<string, string> = {
  confidentialityYears: "how long the host's data must stay secret",
  exposure: "whether the internet can reach the host",
  criticality: "how critical the host is",
  sensitivity: "how sensitive the host's data is",
  purpose: "what the key is used for",
  usage: "what the key is used for",
  algorithm: "the algorithm",
  keyBits: "the key size",
  protocol_version: "the protocol version",
  key_exchange: "the key exchange",
  authentication: "the authentication",
};

export function factLabel(f: string): string {
  return facts[f] ?? f;
}

// Facts an operator can set by describing the host in Fleet.
export const hostFacts = new Set(["confidentialityYears", "exposure", "criticality", "sensitivity"]);

const months = ["January", "February", "March", "April", "May", "June", "July", "August", "September", "October", "November", "December"];

// longDate writes 2030-12-31 as 31 December 2030, whatever the reader's
// time zone: a deadline is a calendar date, not an instant.
export function longDate(date: string): string {
  const m = /^(\d{4})-(\d{2})-(\d{2})$/.exec(date);
  if (!m) return date;
  return `${Number(m[3])} ${months[Number(m[2]) - 1] ?? m[2]} ${m[1]}`;
}

export function deadlineText(code: string, purpose: string | undefined, date: string): string {
  const when = longDate(date);
  switch (code) {
    case "nist_deprecated_after":
      return `NIST deprecates it after ${when}.`;
    case "nist_disallowed_after":
      return `NIST disallows it after ${when}.`;
    case "us_federal_move_by":
      return `Designated US federal systems must move ${purpose ? purposeLabel(purpose) : "it"} by ${when}.`;
    default:
      return `${code}${purpose ? ` (${purpose})` : ""}: ${when}`;
  }
}

// relevantRecommendations keeps the advice for the uses this finding has.
// With its use unknown, all advice applies.
export function relevantRecommendations(a: Assessment): Recommendation[] {
  const any = a.purposes.length === 0 || a.purposes.includes("unknown");
  return a.recommendations.filter((r) => any || !r.purpose || a.purposes.includes(r.purpose));
}

// ML-KEM establishes a key; it never encrypts the data itself.
const kemNote = "ML-KEM sets up a shared key; it does not encrypt data itself, so encrypt the data with a symmetric cipher such as AES-256.";

export function recommendationText(r: Recommendation): string {
  const algs = r.algorithms.map(algorithmLabel).join(" or ") + (r.keyBits ? ` with keys of ${r.keyBits} bits or more` : "");
  const known = r.purpose && r.purpose !== "other" && r.purpose !== "unknown";
  const use = known ? ` for ${purposeLabel(String(r.purpose))}` : "";
  switch (r.code) {
    case "replace_with":
      if (r.algorithms.includes("ML-KEM") && (r.purpose === "encryption" || r.purpose === "key_transport")) {
        return `Move ${purposeLabel(r.purpose)} to key establishment with ${algs}. ${kemNote}`;
      }
      return `Move${use} to ${algs}.`;
    case "prefer_for_long_term_secrecy":
      return `For data that must stay secret for years, prefer ${algs}${use}.`;
    default:
      return `${r.code}${use}: ${algs}`;
  }
}

const sensitivities: Record<string, string> = { low: "Low", moderate: "Moderate", high: "High", unknown: "Not known" };
const reaches: Record<string, string> = {
  internet: "The internet can reach it",
  internal: "Internal network only",
  isolated: "Isolated",
  unknown: "Not known",
};

export const scaleChoices = ["unknown", "low", "moderate", "high"] as const;
export const reachChoices = ["unknown", "internet", "internal", "isolated"] as const;

export function scaleLabel(v: string): string {
  return sensitivities[v] ?? v;
}

export function reachLabel(v: string): string {
  return reaches[v] ?? v;
}

// What ranking uses for a host nobody has described (internal/assessment's
// default context).
const assumedReach = "faces the internet";
const assumedYears = "data secret 2 years";

// contextSummary says in one line what an operator has said about a host,
// and marks as assumed what ranking fills in for the rest.
export function contextSummary(c: HostContext): string {
  const said = [
    c.exposure !== "unknown" ? reachLabel(c.exposure) : null,
    c.criticality !== "unknown" ? `criticality ${scaleLabel(c.criticality).toLowerCase()}` : null,
    c.sensitivity !== "unknown" ? `sensitivity ${scaleLabel(c.sensitivity).toLowerCase()}` : null,
    c.confidentialityYears !== null ? `secret ${yearsText(c.confidentialityYears)}` : null,
  ].filter((p) => p !== null);
  const assumed = [c.exposure === "unknown" ? assumedReach : null, c.confidentialityYears === null ? assumedYears : null].filter((p) => p !== null);
  if (assumed.length > 0) said.push(`Assumed: ${assumed.join(", ")}`);
  const line = said.join(" · ");
  return `${line.charAt(0).toUpperCase()}${line.slice(1)}`;
}

function yearsText(years: number): string {
  return `${years} ${years === 1 ? "year" : "years"}`;
}

// exposureFacts says what the ranking took a host to be. An assessment holds
// the host's details with the defaults filled in and names a default only
// where the priority rests on it, so a value that equals the default and is
// not named could be either: it says so.
export function exposureFacts(a: Assessment): { reach: string; secrecy: string } {
  const say = (value: string, fact: string, isDefault: boolean) => {
    if (a.contextRevision === 0 || a.assumedFacts.includes(fact)) return `Assumed: ${value}`;
    return isDefault ? `${value} (set by an operator, or assumed if nobody has)` : value;
  };
  const { exposure, confidentialityYears: years } = a.context;
  return {
    reach: say(reachLabel(exposure), "exposure", exposure === "internet"),
    secrecy: say(years === null ? "Not known" : yearsText(years), "confidentialityYears", years === 2),
  };
}

// riskText opens a finding: what is wrong with it, in plain words.
export function riskText(a: Assessment, authority: string): string[] {
  const code = a.reasonCodes.find((r) => policyReasons.has(r));
  const verb = weakVerbs[a.classical];
  if (code === "weak_today" && verb) {
    const now = `${authority || "A source"} already ${verb}, with or without a quantum computer.`;
    return a.exposure === "vulnerable" ? [now, "A quantum computer could break it too."] : [now];
  }
  if (a.exposure === "resistant") return [`${priorityHelp.low} This is as of rules ${a.rulesetVersion}.`];
  return [code ? reasonText(code) : (priorityHelp[a.priority] ?? a.priority)];
}

// beforeRemoving follows advice to move to something else.
export const beforeRemoving = "Before you remove this, check which clients still use it.";

// adviceTexts is what to do about a finding, once each. Where the rules hold
// no advice, it says so rather than leave the reader guessing.
export function adviceTexts(a: Assessment): string[] {
  const relevant = relevantRecommendations(a);
  const advice = [...new Set(relevant.map(recommendationText))];
  if (relevant.some((r) => r.code === "replace_with")) advice.push(beforeRemoving);
  if (advice.length > 0) return advice;
  if (a.missingFacts.length > 0) return [`Find out ${[...new Set(a.missingFacts.map(factLabel))].join(", ")}. Then it can be judged.`];
  if (a.exposure === "vulnerable" || a.classical in weakVerbs)
    return ["The rules name no replacement for it. Check the algorithm and what it is used for."];
  return ["The rules ask for no change."];
}
