# Release plan

What v0.1.0 holds, and what waits. Checked against `main` at 2cac9b3 (2026-12-28), plus the pull request that added this page. The lines on rehearsing a release, scanning the pinned tools and the notices file were checked again at 542ff1b (2026-12-30).

**Status: the owner set the date, the features and the order they ship in on 2026-12-25, and moved file paths to v0.2 on 2026-12-27.** No work starts from this page alone.

## v0.1.0 at a glance

| Question | Answer |
| --- | --- |
| Who uses it first | A few people the owner knows, as testers |
| Target date | 2027-01-03 |
| Last day for new features | 2026-12-31. After that, only testing and fixes |
| What gives if it runs late | Features are cut; the date stays |
| How we know it worked | The testers' sanity check finds every feature on the release checklist working |
| What it is called | Not decided. Suggested: a preview |

## Already on `main`

- The host collector, the offline source scanner, the server, the worker and the console.
- Ratings from four sources (NIST, IETF, BSI and UK NCSC), each with its quote, and a priority for each finding.
- All six agreed simplicity cuts, S1 to S6: #106, and S4 in the pull request that added this page. See [Decisions](DECISIONS.md#simplicity-2026-12-14).
- The console redesign: the design system and the app shell (#105), then every page, in the redesign's second pull request.
- The one-command quickstart, guided production setup, and the collector's install, check, upgrade and removal.
- A release workflow that builds, signs and publishes the binaries and images. It has never run, because no version tag exists.

## Features, in the order they ship

Chosen by the owner on 2026-12-25. The console redesign is finished; the rest is not. If time runs short, cut from the bottom of the second list first. "To settle" is what the owner still has to decide before that item is built.

### Ships in v0.1.0

| Feature | Where it stands | To settle |
| --- | --- | --- |
| Console redesign | Done: the design system and app shell (#105), and every page in the redesign's second pull request | Nothing |
| Smooth onboarding of hosts, from adding one to seeing its findings | The Add a host wizard goes from naming a host to its first findings without leaving the flow, in the redesign's second pull request | What "smooth" has to include beyond that |

### In v0.1.0 if there is time

Only after everything above is finished. The report comes first, then the Red Hat packages.

| Feature | Where it stands | To settle |
| --- | --- | --- |
| Report to export | Not built. A CycloneDX CBOM is milestone 5 in the baseline | A report people read, a CBOM for tools, or both |
| Red Hat packages (RPM) | Not built. The collector reads Debian packages (dpkg) only | Which Red Hat versions |

### Moved to v0.2

| Feature | Where it stands | To settle |
| --- | --- | --- |
| Findings show which file they are in | Not built: findings show a line number but no file. Full path by default, with a setting for the relative one. This changes the 2026-12-07 decision to keep paths out of the server | Who may see the paths |
| Live TLS checks | Not built | What may be checked. The baseline rules out enterprise-wide network scanning in V1 |
| A canvas that shows how a finding threatens its host | Not built, and not in either redesign pull request | What it shows. It may only draw facts the product holds, with anything assumed marked |

**Release check:** a checklist of every feature, with what was seen working. The testers go through the same list.

## Not placed yet

Found while checking `main`. The owner has not said whether these belong in v0.1.0.

- The scanner reading `gss-*` SSH key exchange names. The rules already rate them.
- The 30-minute load gate with priorities on. It passed on 2026-12-11, before ranking existed, and no later full run is recorded.
- Done: scanning the pinned tools on pull requests that change them. Stage 3 runs `scripts/ci/osv.sh --tools-if-changed` (#112).
- Done: the third-party notices file among the released collector files. `scripts/ci/release-files.sh` adds it (#112).

## Before the first tag

- [ ] Rehearse a release. The workflow accepts release candidates such as `v0.1.0-rc.1` (#112), so a rehearsal uses one; see [Releases](DEVELOPMENT.md#releases). None has run yet.
- [ ] Decide the license of the built-in rules. They ship under the repository's MIT license until then.
- [ ] Repository settings only the owner can change or check: the `release` environment needs the owner's approval, `main` requires "✅ All required checks", CodeQL and one review, and private vulnerability reporting is on.
- [ ] After the first push, make the two GHCR images public.

## Later

Every new idea goes here.

Parked by the owner:
- A separate rules repository, with signed rule updates, offline import, rollback and assessment history.
- Kubernetes: running QuantumRadar on it, and scanning workloads in pods.
- TLS cipher-suite rules (RFC 9325). The scanner has to read cipher suites first.
- PostgreSQL 19, until an upgrade from 16 is tested.
- Node 24 and Java 25 images.
- Vite 8. It needs lightningcss, whose MPL-2.0 license is outside the allowlist.

Raised, with no decision yet:
- GitHub, GitLab and Bitbucket adapters (milestone 6 in the baseline).
- What a host can reach, migration waves, and progress over time.
- Letting users choose which sources count for them.
- Reporting ML-DSA certificates by name.

## Changing this page

- Only the owner moves a line between these lists.
- A line is done when the code is on `main`, and it then names the pull request.
