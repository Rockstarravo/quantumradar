import { describe, expect, it } from "vitest";
import type { Assessment } from "./api";
import {
  classicalLabel,
  contextSummary,
  deadlineText,
  exposureLabel,
  factLabel,
  longDate,
  priorityLabel,
  purposeLabel,
  reachLabel,
  reasonText,
  recommendationText,
  relevantRecommendations,
  scaleLabel,
} from "./priority";

describe("priority words", () => {
  it("shows a code it does not know as it is", () => {
    for (const f of [priorityLabel, exposureLabel, classicalLabel, purposeLabel, reasonText, factLabel, scaleLabel, reachLabel]) {
      expect(f("from_a_newer_server")).toBe("from_a_newer_server");
    }
    expect(priorityLabel("pending")).toBe("Not ranked yet");
    expect(classicalLabel("broken")).toBe("Broken today");
    expect(exposureLabel("not_applicable")).toBe("Quantum exposure does not apply to this observation");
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
    expect(recommendationText({ code: "replace_with", purpose: "encryption", algorithms: ["ML-KEM"] })).toContain("shared secret");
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
    expect(contextSummary({ ...unknown, revision: 0 })).toBe("Not described");
    expect(contextSummary({ ...unknown, revision: 2 })).toBe("Described as not known");
    expect(contextSummary({ ...unknown, confidentialityYears: 0, revision: 1 })).toBe("secret 0 years");
    expect(contextSummary({ ...unknown, exposure: "isolated", sensitivity: "high", revision: 1 })).toBe("Isolated · sensitivity high");
  });
});
