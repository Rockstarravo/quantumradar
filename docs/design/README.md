# QuantumRadar console: design standard (approved by the owner, 2026-12-22)

Written 2026-12-17, updated 2026-12-25, after the owner's review of the console on localhost. Goal: a console that looks credible to the public and to enterprises: a real design system with icons, typography, spacing, colour, components and polish, small enough for an open-source project to maintain. This is a standard plus a build order.

How it is built, enforced and maintained (tokens source, lint, component library, gallery, layout primitives, CI checks, process): [ui-engineering.md](ui-engineering.md). The two files together are the standard.

What's wrong today (from the screenshots): GitHub-like dark default with no system behind it. No icons anywhere. One font size and weight for almost everything, so nothing leads the eye. Every tile, chip and button has the same weight. Help text sits above the data. Internal terms ("legacy schedule", "with no end", "Not described", "another use") and raw IDs are on screen. Rating and priority use look-alike pills with no label telling them apart.

## 1. Reference tool (owner picked C, Dependency-Track, 2026-12-21)

We copy no code, images or assets from these. They set the bar for layout, density and wording.

| Option | What it is | Why it fits | Watch out for |
|---|---|---|---|
| A. GitHub code scanning and Dependabot alerts (Primer design system, MIT) | Security alerts list and alert detail pages | Closest to what users already know; alert list then detail; very clear severity and state labels; today's palette is already close | Hosted product, not a self-hosted console |
| B. Grafana (open source, AGPL-3.0) | Ops dashboards and admin pages, self-hosted | Enterprise ops teams know it; strong dark and light themes; good tables, side menu, empty states | Dense; built for charts, so less of a list-then-detail model |
| C. OWASP Dependency-Track (Apache-2.0) | Self-hosted SBOM and vulnerability portfolio | Same domain: components, findings, severity, projects; open-source security tool | Its own look is plainer; better for information layout than for polish |

OWNER'S PICK (2026-12-21): C, OWASP Dependency-Track. Follow it for information layout: how a self-hosted security portfolio organises projects (hosts here), components, findings, severity and audit state, and how its findings list and detail pages are laid out. Its look is plainer, so the polish (icons, type, spacing, colour, light and dark themes) comes from this brief's own standard in sections 2 to 6, not from Dependency-Track. The earlier recommendation was A; it is kept below only as a record.

Earlier recommendation (not chosen): A for look, wording and the findings flow, borrowing B's side menu and theme handling. The reference tools' licences are as I know them and were not re-read; they matter only if we copied something, which we won't (see [ui-engineering.md](ui-engineering.md) section 9).

## 2. Stack

Keep the current minimal stack: React, Vite, plain CSS with design tokens, existing components. No CSS framework or component library. Reasons: the CSP (style-src 'self', no inline styles) already fits plain CSS classes; no new runtime dependency to track; the console is small enough that a token file plus about 15 components covers it.

Two asset additions are needed, as files in the repo, not npm packages:
- Icons: Lucide (ISC licence; icons derived from Feather are also MIT, so Lucide's whole licence file is kept). Copy only the SVGs used (about 25) into web/src/ui/icons/ with Lucide's licence file and the Lucide version noted. One `Icon` component renders them by name. Alternative if the owner prefers updates through Dependabot: the `lucide-react` package pinned (a new dependency, ISC).
- Fonts: Inter for interface text and JetBrains Mono for IDs, commands and hashes (both SIL Open Font Licence 1.1), served from the app itself as woff2 files, Latin subset. No font CDN: enterprises run this offline and behind strict CSPs. Licence files committed beside the fonts. All licence duties: [ui-engineering.md](ui-engineering.md) section 9.

## 3. Design tokens

Every colour, size and space in the console comes from a token. The source file, tiers, naming and the lint that enforces this are in [ui-engineering.md](ui-engineering.md) sections 1 and 2; web/src/ui/tokens/tokens.css is generated from web/src/ui/tokens/tokens.json.

- Themes: light and dark, following the operating system's setting (prefers-color-scheme). No in-app toggle for now, since the console keeps no browser storage.
- Colour: a neutral scale (11 steps) for surfaces, borders and text; one accent (blue) for links, focus and primary actions; semantic colours: critical, high, medium, low, success, info, unknown. Each semantic colour has a text, background and border token per theme.
- Contrast: WCAG 2.2 AA. Body text 4.5:1 or more against its background; large text, icons and control borders 3:1 or more. A Vitest test reads the token pairs and fails below these ratios, in both themes.
- Type scale (Inter): 12 caption, 13 table and secondary, 14 body, 16 section title, 20 page title, 28 big numbers. Weights 400, 500, 600 only. Tabular numbers in tables and counts. Line height 1.5 for text, 1.25 for headings.
- Spacing: 4 px base: 4, 8, 12, 16, 24, 32, 48. Radius: 4 (badges), 6 (controls), 8 (cards and drawer).
- Layout: 12-column grid, content max width 1440 px, page padding 32 px. Desktop first: designed at 1440 x 900, must work at 1280 and stay usable at 1024. Phones out of scope.
- Elevation: borders in dark theme, light shadows in light theme. Motion 150 ms, none when prefers-reduced-motion is set.

## 4. Components (one set, used everywhere)

App shell (left side menu with icon and label, grouped: Overview, Risk, Inventory, Administration; user menu top right showing the person's name and role), page header (title, one-line description, primary action on the right), button (primary, secondary, quiet, danger; small and medium), icon button with a label for screen readers, rating badge, priority badge, state badge, table, filter bar, active filter chip, stat tile, card, drawer, tabs, tooltip, empty state, loading skeleton, error banner, toast, copy field (monospace, middle-truncated, Copy icon), pagination.

Rules:
- Rating and priority must never look alike. Rating badge: outlined, the word plus the source ("Disallowed · NIST"). Priority badge: filled, with a level icon (three, two, one bars, or a question mark for Unknown). Column headers say "Rating" and "Priority", and a one-line legend explains both on Findings.
- Colour is never the only signal: every badge has a word, and state badges an icon.
- Every interactive element has hover, visible focus (2 px accent ring), active and disabled states. Every data view has loading, empty, error and partial-data states, each with a next step.
- Tables: sticky header, 40 px rows (compact) by default, numbers right-aligned, the whole row opens the detail, actions in a "More" menu at the row end, not as several buttons.

## 5. Page layouts

- Home: answers "what should I fix next?" Top: "Fix next", the five highest-priority findings that are not already quantum-safe, each with its one-line reason and a link. Beside it: findings by priority as a short stacked bar with counts, and findings by rating. Below: coverage (scanned, partial, failed), collector health, and the rules in use (version and the four sources). New install: one empty state with the three setup steps.
- Findings: the list comes first. One compact summary row (priority counts that also act as filters), one filter row (search plus dropdowns), active filters as removable chips that show names, then the table. Help text moves to tooltips and docs. Columns: Priority, Rating, Finding (algorithm and what it is), Host, State, Last seen.
- Finding drawer: a summary at the top (rating, priority, the one reason, what to do). Then "Why this priority", "Why this rating" (one badge per source), Evidence, and Technical details (IDs and copy fields, collapsed by default).
- Fleet: hosts with status, last scan result, findings by priority, and host details shown as "Assumed: faces the internet, data secret 2 years" (not "Not described"), with a Set details action. Scope internals and IDs move into the host's detail.
- Collectors, Scans, Coverage, System health: same table and badge set; Scans says in plain words why a scan was partial or failed; System health is a status list with icons.

## 6. Wording

See [wording.md](wording.md).

## 7. Look before merge (rule for every web/ PR)

- A Playwright job (e2e/, already in CI) opens every page of the quickstart, run with the opt-in preflight check profile (the demo was removed in #91), in light and dark at 1440 x 900 and saves screenshots as a build artifact. Visual diffs are not a gate (too flaky); the screenshots are for people.
- Every web/ PR description embeds before and after screenshots of each changed page.
- The owner reviews the screenshots against this standard before merging. A PR that changes the look without screenshots isn't ready.
- An accessibility check runs in the same Playwright job (keyboard only, labelled controls, focus visible).

## 8. Build order

Two feature-sized PRs, one after the other, as set out in [ui-engineering.md](ui-engineering.md) section 8:
A. Design system and app shell.
B. Every page on the new system: Findings and its drawer, Home, Fleet, Collectors, Scans, Coverage, System health.

## 9. Lessons from Orca Security's PQC module (owner said add them, 2026-12-23)

Source: Orca's public PQC pages (launch post 2026-11-19, PQC data sheet 2026-10, compliance post 2026-07-10). Read from their text only; their screenshots had no captions, so nothing here copies their look. References for layout and flow, like section 1.

Fits the current plan (build in the PR named, A or B):
- Count headline: one plain sentence with the scale, e.g. "21 of 34 hosts use quantum-vulnerable keys". Home "Fix next" header and the Findings summary row (PR B).
- Group and filter by rating as well as priority on Findings (PR B), using the existing filter bar and chips.
- Finding drawer opens with a plain-language explanation of the risk, then the key or certificate and its rating badges (PR B). This strengthens section 5's drawer summary.
- Exposure panel in the drawer, using data we already hold: host details (faces the internet or not, years of secrecy, shown as Assumed when unset) and the ports or endpoints where the finding was seen (PR B).

Needs the owner's decision first (not in either PR; behind the Dec 16 gate):
- Reachability: what the host can reach (databases, storage with sensitive data). We collect no such data today.
- Migration waves: group findings as "fix now", "harvest-now-decrypt-later exposure" and "plan later". Would change how priority is presented.
- Progress over time chart: needs scan history, which simplicity decision S7 deferred until the rules repo ships.
- One-click report (and CBOM export in CycloneDX): new feature.

Kept as our difference: every rating shows its source and quote (NIST, IETF, BSI, NCSC). Orca rates by algorithm and key length and names only NIST and the EU Cyber Resilience Act.
