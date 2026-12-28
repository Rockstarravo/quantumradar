import type { Assessment, Finding } from "../api";
import { concernHelp, concernLabel, detectorLabel, findingText, kindLabel, sharedText, stateLabel } from "../labels";
import {
  adviceTexts,
  algorithmLabel,
  classicalLabel,
  deadlineText,
  exposureFacts,
  exposureLabel,
  factLabel,
  hostFacts,
  keySizeText,
  pending,
  priorityHelp,
  priorityReason,
  purposeLabel,
  reasonText,
  riskText,
} from "../priority";
import { Ago } from "../Status";
import { CopyField, DescriptionList, Disclosure, Drawer, Inline, List, Muted, Section, Stack, Text } from "../ui";
import { authorityName, RatingCell, RatingDetails } from "./Ratings";
import { findingName, PriorityCell } from "./shared";

const points = (texts: string[]) => texts.map((t) => ({ key: t, body: t }));

// WhyPriority explains the ranking: the reasons, the dates that matter and
// what was assumed.
function WhyPriority({ finding: f, assessment: a, authority }: { finding: Finding; assessment: Assessment; authority: string }) {
  const why = priorityReason(a, authority);
  // What the opening and the line above already say is not said again.
  const more = a.reasonCodes.map(reasonText).filter((t) => !why.includes(t) && !riskText(a, authority).includes(t));
  return (
    <Section title={findingText.whyPriority} level={3}>
      <Inline>
        <PriorityCell finding={f} />
        <span data-reason>{why}</span>
      </Inline>
      <Text>{findingText.fromRating}</Text>
      {more.length > 0 && <List bullets items={points(more)} />}
      {f.artifactKind === "source" && <Text tone="muted">{findingText.sourceOnly}</Text>}
      {a.assumed && (
        <Section title={findingText.assumed} level={4}>
          <Text>
            {findingText.nobodySaid(a.assumedFacts.map(factLabel).join(", or "))}
            {a.assumedFacts.some((x) => hostFacts.has(x)) && ` ${findingText.setInFleet}`}
          </Text>
        </Section>
      )}
      {a.missingFacts.length > 0 && (
        <Section title={findingText.helps} level={4}>
          <List bullets items={points(a.missingFacts.map(factLabel))} />
        </Section>
      )}
      {a.deadlines.length > 0 && (
        <Section title={findingText.deadlines} level={4}>
          <List bullets items={points(a.deadlines.map((d) => deadlineText(d.code, d.purpose, d.date)))} />
          <Text tone="muted">{findingText.deadlinesHelp}</Text>
        </Section>
      )}
      {a.citations.length > 0 && (
        <Section title={findingText.sources} level={4}>
          <List
            bullets
            items={a.citations.map((c) => ({
              key: c,
              body: (
                <a href={c} target="_blank" rel="noopener noreferrer">
                  {c}
                </a>
              ),
            }))}
          />
        </Section>
      )}
    </Section>
  );
}

// Exposure is what a quantum computer means for the finding, and how open
// its host is, from the host details the ranking used.
function Exposure({ assessment: a }: { assessment: Assessment }) {
  const host = exposureFacts(a);
  const quantum = exposureLabel(a.exposure);
  return (
    <Section title={findingText.exposure} level={3}>
      <DescriptionList
        facts={[
          { label: findingText.quantum, value: a.exposure === "resistant" ? findingText.asOfRules(quantum, a.rulesetVersion) : quantum },
          { label: findingText.today, value: classicalLabel(a.classical) },
          { label: findingText.usedFor, value: [...new Set(a.purposes.map(purposeLabel))].join(", ") },
          { label: findingText.keyAssessed, value: a.keyBits === undefined ? null : keySizeText(a.keyBits, a.keyBitsFromName) },
          { label: findingText.reachable, value: host.reach },
          { label: findingText.secrecy, value: host.secrecy },
        ]}
      />
    </Section>
  );
}

// Concerns come from a finding's assessment: before the worker ranks it
// they are not known, which is not the same as none.
function Concerns({ finding: f }: { finding: Finding }) {
  if (f.concerns.length > 0)
    return (
      <List
        items={f.concerns.map((c) => ({
          key: c,
          body: (
            <>
              {concernLabel(c)} <Muted>{concernHelp[c]}</Muted>
            </>
          ),
        }))}
      />
    );
  if (f.assessment) return <Muted>{findingText.noConcerns}</Muted>;
  return <Muted help={concernHelp[pending]}>{findingText.notKnownYet}</Muted>;
}

function Evidence({ finding: f }: { finding: Finding }) {
  const e = f.evidence;
  return (
    <Section title={findingText.evidence} level={3}>
      {!e && <Text tone="muted">{findingText.gone}</Text>}
      <DescriptionList
        facts={[
          { label: findingText.host, value: f.assetName },
          { label: findingText.what, value: kindLabel(f.artifactKind) },
          ...(e
            ? [
                { label: findingText.algorithm, value: e.algorithm && algorithmLabel(e.algorithm) },
                { label: findingText.keySize, value: e.keyBits === null ? null : findingText.bits(e.keyBits) },
                { label: findingText.curve, value: e.curve },
                { label: findingText.usedFor, value: e.purpose && purposeLabel(e.purpose) },
                { label: findingText.library, value: [e.library, e.libraryVersion].filter(Boolean).join(" ") },
                { label: findingText.line, value: e.line },
                { label: findingText.confidence, value: e.confidence },
                { label: findingText.seenIn, value: findingText.origins[e.source] ?? e.source },
              ]
            : []),
          { label: findingText.foundBy, value: detectorLabel(f.detector) },
          { label: findingText.state, value: stateLabel(f.state) },
          { label: findingText.concerns, value: <Concerns finding={f} /> },
          { label: findingText.firstFound, value: <Ago value={f.firstSeen} /> },
          { label: findingText.lastSeen, value: <Ago value={f.lastSeen} /> },
          { label: findingText.seenAt, value: e && <Ago value={e.observedAt} /> },
        ]}
      />
    </Section>
  );
}

function Technical({ finding: f }: { finding: Finding }) {
  const id = (label: string, value: string | null) => ({ label, value: value && <CopyField value={value} label={sharedText.copyID(label)} /> });
  const a = f.assessment;
  return (
    <Disclosure title={sharedText.technical}>
      <Stack gap="3">
        {a && <Text>{findingText.rankedBy(a.ruleId, a.rulesetVersion, a.policyVersion, a.contextRevision)}</Text>}
        <DescriptionList
          facts={[
            { label: findingText.evidenceType, value: f.evidenceType.replaceAll("_", " ") },
            { label: findingText.detector, value: f.evidence ? findingText.detectorVersion(f.detector, f.evidence.detectorVersion) : f.detector },
            id(findingText.fingerprint, f.fingerprint),
            id(findingText.hostID, f.assetId),
            id(findingText.scopeID, f.scopeId),
            id(findingText.evidenceID, f.observationId),
          ]}
        />
      </Stack>
    </Disclosure>
  );
}

// FindingDetails opens with what is wrong and what to do about it, then
// shows what that rests on.
export function FindingDetails({ finding: f, onClose }: { finding: Finding; onClose: () => void }) {
  const a = f.assessment;
  const authority = a?.headlineAuthority ? authorityName(a.headlineAuthority) : "";
  return (
    <Drawer title={findingText.title(findingName(f), f.assetName)} onClose={onClose}>
      <Stack gap="5">
        <Stack gap="3">
          <Inline>
            {a && <RatingCell assessment={a} />}
            <PriorityCell finding={f} />
          </Inline>
          {(a ? riskText(a, authority) : [priorityHelp[pending]]).map((t) => (
            <Text key={t}>{t}</Text>
          ))}
        </Stack>
        {a && (
          <>
            <Section title={findingText.whatToDo} level={3}>
              <List bullets items={points(adviceTexts(a))} />
            </Section>
            <WhyPriority finding={f} assessment={a} authority={authority} />
            <Section title={findingText.whyRating} level={3}>
              <RatingDetails finding={f} assessment={a} />
            </Section>
            <Exposure assessment={a} />
          </>
        )}
        <Evidence finding={f} />
        <Technical finding={f} />
      </Stack>
    </Drawer>
  );
}
