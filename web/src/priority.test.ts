import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { describe, expect, it } from "vitest";
import type { Assessment } from "./api";
import {
  classicalLabel,
  contextSummary,
  deadlineText,
  exposureLabel,
  factLabel,
  keySizeText,
  longDate,
  priorityHelpFor,
  priorityLabel,
  quantumSafe,
  purposeLabel,
  reachLabel,
  reasonText,
  recommendationText,
  relevantRecommendations,
  scaleLabel,
  adviceTexts,
  algorithmLabel,
  beforeRemoving,
  exposureFacts,
  riskText,
} from "./priority";

describe("priority words", () => {
  it("shows a code it does not know as it is", () => {
    for (const f of [priorityLabel, exposureLabel, classicalLabel, purposeLabel, reasonText, factLabel, scaleLabel, reachLabel]) {
      expect(f("from_a_newer_server")).toBe("from_a_newer_server");
    }
    expect(priorityLabel("pending")).toBe("Not ranked yet");
    expect(classicalLabel("broken")).toBe("Broken today");
    expect(classicalLabel("disallowed")).toBe("Disallowed today");
    expect(exposureLabel("not_applicable")).toBe("Quantum risk does not apply to this evidence on its own");
  });

  // Every word the shipped rules can send has its own text, so a finding
  // never shows a raw code.
  it("has text for every reason and use the rules give", () => {
    type Rule = { reasonCodes?: string[]; purpose?: string; defaultPurposes?: Record<string, string[]> };
    const rules = (JSON.parse(readFileSync(resolve(process.cwd(), "../internal/knowledge/baseline.json"), "utf8")) as { rules: Rule[] }).rules;
    const raw: string[] = [];
    for (const r of rules) {
      raw.push(...(r.reasonCodes ?? []).filter((code) => reasonText(code) === code));
      raw.push(...[r.purpose ?? "hashing", ...Object.values(r.defaultPurposes ?? {}).flat()].filter((p) => purposeLabel(p).includes("_")));
    }
    expect(raw).toEqual([]);
    expect(purposeLabel("signature_generation")).toBe("signing");
    expect(purposeLabel("signature_verification")).toBe("checking signatures");
    expect(purposeLabel("decryption")).toBe("decryption only");
    expect(reasonText("deprecated_after_2030")).toBe("NIST deprecates it after 2030 and disallows it after 2035 (IR 8547).");
  });

  it("writes deadlines as calendar dates, whatever the time zone", () => {
    expect(longDate("2030-12-31")).toBe("31 December 2030");
    expect(longDate("2031-01-01")).toBe("1 January 2031");
    expect(longDate("2030-13-01")).toBe("1 13 2030");
    expect(longDate("31/12/2030")).toBe("31/12/2030");
    expect(deadlineText("us_federal_move_by", undefined, "2030-12-31")).toBe("Designated US federal systems must move it by 31 December 2030.");
    expect(deadlineText("later", undefined, "2040-02-03")).toBe("later: 3 February 2040");
  });

  it("words advice, with key sizes and without a use", () => {
    expect(recommendationText({ code: "prefer_for_long_term_secrecy", algorithms: ["AES"], keyBits: 256 })).toBe(
      "For data that must stay secret for years, prefer AES with keys of 256 bits or more.",
    );
    expect(recommendationText({ code: "replace_with", algorithms: ["SHA-256", "SHA-3"] })).toBe("Move to SHA-256 or SHA-3.");
    expect(recommendationText({ code: "next", purpose: "hashing", algorithms: ["X"] })).toBe("next for hashing: X");
  });

  it("keeps the advice for the uses a finding has", () => {
    const base = {
      recommendations: [
        { code: "replace_with", purpose: "signature", algorithms: ["ML-DSA"] },
        { code: "replace_with", purpose: "encryption", algorithms: ["ML-KEM"] },
        { code: "replace_with", algorithms: ["SHA-256"] },
      ],
    } as Assessment;
    const codes = (purposes: string[]) => relevantRecommendations({ ...base, purposes }).map((r) => r.algorithms[0]);
    expect(codes(["signature"])).toEqual(["ML-DSA", "SHA-256"]);
    expect(codes(["unknown"])).toEqual(["ML-DSA", "ML-KEM", "SHA-256"]);
    expect(codes([])).toEqual(["ML-DSA", "ML-KEM", "SHA-256"]);
  });

  it("sums up a host's description in one line", () => {
    const unknown = { sensitivity: "unknown", confidentialityYears: null, exposure: "unknown", criticality: "unknown" };
    expect(contextSummary({ ...unknown, revision: 0 })).toBe("Assumed: faces the internet, data secret 2 years");
    expect(contextSummary({ ...unknown, revision: 2 })).toBe("Assumed: faces the internet, data secret 2 years");
    expect(contextSummary({ ...unknown, confidentialityYears: 0, revision: 1 })).toBe("Secret 0 years · Assumed: faces the internet");
    expect(contextSummary({ ...unknown, exposure: "isolated", sensitivity: "high", revision: 1 })).toBe(
      "Isolated · sensitivity high · Assumed: data secret 2 years",
    );
  });

  // F3: ML-KEM establishes a key; it is never described as a cipher for the data.
  it("describes ML-KEM as key establishment, not as a cipher for the data", () => {
    const kem = "ML-KEM sets up a shared key; it does not encrypt data itself, so encrypt the data with a symmetric cipher such as AES-256.";
    expect(recommendationText({ code: "replace_with", purpose: "encryption", algorithms: ["ML-KEM"] })).toBe(
      `Move encryption to key establishment with ML-KEM. ${kem}`,
    );
    expect(recommendationText({ code: "replace_with", purpose: "key_transport", algorithms: ["ML-KEM"] })).toBe(
      `Move key transport to key establishment with ML-KEM. ${kem}`,
    );
    // Key exchange already is key establishment.
    expect(recommendationText({ code: "replace_with", algorithms: ["ML-KEM", "ML-KEM-768+X25519"] })).toBe("Move to ML-KEM or ML-KEM-768+X25519.");
  });

  // F5 and F6: the new reasons and facts in words.
  it("names refused key sizes, a TLS version alone, and what still needs verifying", () => {
    expect(reasonText("version_recorded_needs_verification")).toBe("Version recorded. Key exchange and authentication still need verification.");
    expect(reasonText("key_size_conflict")).toBe("The key size given differs from the size the algorithm's name states, so it is not rated.");
    expect(reasonText("unsupported_key_size")).toBe("The key size is not one this algorithm has, so it is not rated.");
    expect(reasonText("unrecognized_purpose")).toBe("The use reported is not one the rules know, so it is not rated.");
    expect(reasonText("no_advice_for_purpose")).toBe("The rules hold no advice for this use; what the key is really used for is needed.");
    expect(factLabel("key_exchange")).toBe("the key exchange");
    expect(factLabel("authentication")).toBe("the authentication");
    expect(keySizeText(128, true)).toBe("128 bits, as the algorithm's name states");
    expect(keySizeText(256, false)).toBe("256 bits");
  });

  it("gives a TLS version alone a neutral Low tooltip, never a safe one", () => {
    const base = { priority: "low", reasonCodes: ["not_quantum_vulnerable"] } as unknown as Assessment;
    expect(priorityHelpFor(base)).toBe("Not open to a quantum computer under current NIST standards.");
    const tls = { priority: "low", reasonCodes: ["version_recorded_needs_verification"] } as unknown as Assessment;
    expect(priorityHelpFor(tls)).toBe(
      "Low: the version alone shows no quantum risk, but it is not a sign of safety. Check the key exchange and authentication.",
    );
  });

  it("calls only a Low finding that is not quantum-vulnerable safe", () => {
    const of = (priority: string, ...reasonCodes: string[]) => quantumSafe({ priority, reasonCodes } as unknown as Assessment);
    expect(of("low", "not_quantum_vulnerable", "hash_no_transition")).toBe(true);
    expect(of("low", "version_recorded_needs_verification")).toBe(false);
    expect(of("low", "a_newer_reason")).toBe(false);
    expect(of("unknown", "not_enough_to_rank")).toBe(false);
    expect(of("high", "not_quantum_vulnerable")).toBe(false);
    expect(quantumSafe(null)).toBe(false);
  });

  it("gives an algorithm one name, however a tool wrote it", () => {
    for (const name of ["TLSv1", "TLSV1", "TLSv1.0", "TLS 1.0", "tls1"]) expect(algorithmLabel(name)).toBe("TLS 1.0");
    expect([algorithmLabel("SSLv3"), algorithmLabel("TLSv1.3"), algorithmLabel("TLS")]).toEqual(["SSL 3.0", "TLS 1.3", "TLS"]);
    expect([algorithmLabel("ECDSA"), algorithmLabel("ML-KEM-768")]).toEqual(["ECDSA", "ML-KEM-768"]);
  });

  const ranked = (over: Partial<Assessment>) =>
    ({
      priority: "high",
      classical: "acceptable",
      exposure: "vulnerable",
      purposes: [],
      reasonCodes: [],
      missingFacts: [],
      recommendations: [],
      assumedFacts: [],
      rulesetVersion: "2026.12.1",
      contextRevision: 1,
      context: { sensitivity: "unknown", confidentialityYears: 2, exposure: "internet", criticality: "unknown", revision: 1 },
      ...over,
    }) as Assessment;

  it("opens a finding with the risk in plain words", () => {
    const weak = { classical: "disallowed", reasonCodes: ["weak_today"] };
    expect(riskText(ranked({ ...weak, exposure: "not_applicable" }), "NIST")).toEqual([
      "NIST already disallows it, with or without a quantum computer.",
    ]);
    expect(riskText(ranked(weak), "")).toEqual([
      "A source already disallows it, with or without a quantum computer.",
      "A quantum computer could break it too.",
    ]);
    expect(riskText(ranked({ exposure: "resistant" }), "")).toEqual([
      "Not open to a quantum computer under current NIST standards. This is as of rules 2026.12.1.",
    ]);
    expect(riskText(ranked({ reasonCodes: ["shor_factoring", "quantum_vulnerable_signature"] }), "")).toEqual([
      "A quantum computer could forge its signatures.",
    ]);
    expect(riskText(ranked({ priority: "medium" }), "")).toEqual(["Open to a quantum computer: plan the move."]);
    expect(riskText(ranked({ priority: "brand_new" as Assessment["priority"] }), "")).toEqual(["brand_new"]);
  });

  it("says what to do, or that the rules hold no advice", () => {
    expect(adviceTexts(ranked({ recommendations: [{ code: "replace_with", purpose: "other", algorithms: ["TLSv1.3", "TLSv1.2"] }] }))).toEqual([
      "Move to TLS 1.3 or TLS 1.2.",
      beforeRemoving,
    ]);
    expect(adviceTexts(ranked({ missingFacts: ["keyBits"] }))).toEqual(["Find out the key size. Then it can be judged."]);
    expect(adviceTexts(ranked({}))).toEqual(["The rules name no replacement for it. Check the algorithm and what it is used for."]);
    expect(adviceTexts(ranked({ exposure: "resistant" }))).toEqual(["The rules ask for no change."]);
  });

  it("warns once, last, to check for clients before moving to something else", () => {
    const move = (purpose: string, algorithm: string) => ({ code: "replace_with", purpose, algorithms: [algorithm] });
    const several = adviceTexts(
      ranked({ purposes: ["signature", "key_establishment"], recommendations: [move("signature", "ML-DSA"), move("key_establishment", "ML-KEM")] }),
    );
    expect(several).toHaveLength(3);
    expect(several[2]).toBe("Before you remove this, check which clients still use it.");
    expect(several.filter((t) => t === beforeRemoving)).toHaveLength(1);
    // Advice for a use this finding does not have says nothing about it.
    expect(adviceTexts(ranked({ purposes: ["signature"], recommendations: [move("encryption", "AES")] }))).not.toContain(beforeRemoving);
    // Nothing to move to: no change asked, no replacement named, a fact missing, or only a preference.
    for (const over of [
      { exposure: "resistant" as const },
      {},
      { missingFacts: ["keyBits"] },
      { recommendations: [{ code: "prefer_for_long_term_secrecy", purpose: "other", algorithms: ["AES"] }] },
    ]) {
      expect(adviceTexts(ranked(over))).not.toContain(beforeRemoving);
    }
  });

  it("marks what is assumed about a host, and never passes a default off as said", () => {
    const { context } = ranked({});
    expect(exposureFacts(ranked({ contextRevision: 0 }))).toEqual({ reach: "Assumed: The internet can reach it", secrecy: "Assumed: 2 years" });
    expect(exposureFacts(ranked({ assumedFacts: ["exposure"] }))).toEqual({
      reach: "Assumed: The internet can reach it",
      secrecy: "2 years (set by an operator, or assumed if nobody has)",
    });
    expect(exposureFacts(ranked({ context: { ...context, exposure: "isolated", confidentialityYears: 1 } }))).toEqual({
      reach: "Isolated",
      secrecy: "1 year",
    });
    expect(exposureFacts(ranked({ context: { ...context, confidentialityYears: null } })).secrecy).toBe("Not known");
  });
});
