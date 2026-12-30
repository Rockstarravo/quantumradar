# Wording

The rules for every word in the console. Part of the [design standard](README.md).

- Plain words from labels.ts only. Sentence case. One term per idea: "rating" is what a standard says; "priority" is what to fix first.
- No internal terms on screen. Replace at least: "legacy schedule", "with no end", "Not described", "another use", "other" (as a purpose), "observation", "scope revision".
- No raw IDs as labels. IDs appear only in Technical details, in a copy field.
- Times as "15 minutes ago", with the exact time on hover. One display name per algorithm ("TLS 1.0", never "TLSV1" and "TLSv1" side by side).
- Every error and empty state says what happened and the next step.

## Terms to replace

The brief names the terms and gives the replacement for "Not described". The others were settled in pull request B, which replaced every term here.

| Internal term | Where it was | Instead |
| --- | --- | --- |
| legacy schedule | Fleet, a host's scopes | Say when it scans, such as "Every day at 04:30 UTC" or "12 hours after its last complete or partial scan" |
| with no end | Fleet, a host's collectors | Leave it out; say only when an assignment does end |
| Not described | Fleet, for ranking | "Assumed: faces the internet, data secret 2 years" |
| another use, other (as a purpose) | Findings, the drawer | Say that the use is not known |
| observation | Technical details | Evidence |
| scope revision | Fleet, a host's scopes | Leave it out; it belongs in technical details |
