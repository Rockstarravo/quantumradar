import { useEffect, useRef, useState, type FormEvent, type ReactNode } from "react";
import { api, isDisplayName, isToken, tidyName } from "../api";
import { detectorLabel, fleetText, freshnessText, scheduleText, scopeText, wizardText as text } from "../labels";
import { contextSummary } from "../priority";
import { folderProblem, hostDetectors, overlapping, policyJSON, selectorFlags, usualFolders, type Folder } from "../hostScope";
import { OutcomeLine, useAction } from "../useAction";
import { Enrollment } from "./Enrollment";
import { defaultSchedule, Schedule, scheduleFields } from "./Schedule";
import {
  Banner,
  Button,
  Card,
  CheckField,
  CodeBlock,
  DescriptionList,
  Field,
  FieldGroup,
  Inline,
  List,
  Muted,
  Section,
  SelectField,
  Stack,
  Steps,
  Text,
} from "../ui";

const review = 3;
const install = 4;
const firstScan = 5;
// Which folders a new host starts with: the usual places, /etc alone, or
// those someone types.
type Place = keyof typeof text.places;
const onlyEtc: Folder[] = [{ handle: "etc", root: "/etc" }];
// What ranking uses until someone sets the host's details.
const undescribed = { sensitivity: "unknown", confidentialityYears: null, exposure: "unknown", criticality: "unknown", revision: 0 };

// AddHost walks an operator through a new host: its name, what to look
// for, which folders to read, enrollment, then its first scan and what it
// found. It registers the host and
// its first scope with IDs chosen once, so sending again after a lost
// answer replays instead of creating a second host.
export function AddHost({ onChanged, onClose }: { onChanged: () => void; onClose: () => void }) {
  const [step, setStep] = useState(0);
  const [ids] = useState(() => ({ asset: crypto.randomUUID(), scope: crypto.randomUUID() }));
  const [name, setName] = useState("");
  const [title, setTitle] = useState("");
  const [group, setGroup] = useState("default");
  const [detectors, setDetectors] = useState(() => new Set(hostDetectors.map((d) => d.id)));
  const [schedule, setSchedule] = useState(defaultSchedule);
  const [place, setPlace] = useState<Place>("usual");
  const [own, setOwn] = useState<Folder[]>(onlyEtc);
  const folders = place === "usual" ? usualFolders : place === "etc" ? onlyEtc : own;
  const [tried, setTried] = useState(false);
  // Once the host is registered, its name and group are fixed: the same
  // ID with another name would be refused.
  const [registered, setRegistered] = useState(false);
  const [outcome, run] = useAction();
  const heading = useRef<HTMLHeadingElement>(null);
  const first = useRef(true);
  useEffect(() => {
    // Move focus to each new step's heading, but not on first open.
    if (first.current) {
      first.current = false;
      return;
    }
    heading.current?.focus();
  }, [step]);

  // The display name falls back to the host name, which is always a valid
  // name once the host name itself is.
  const displayName = tidyName(title) || name;
  const badTitle = !isDisplayName(displayName);
  const problems = [
    !isToken(name) ? text.badHost : badTitle ? fleetText.badName : !isToken(group) ? text.badGroup : "",
    detectors.size === 0 ? scopeText.needDetector : "",
    foldersProblem(folders),
  ];
  const next = (e: FormEvent) => {
    e.preventDefault();
    setTried(true);
    if (problems[step]) return;
    setTried(false);
    setStep((s) => s + 1);
  };
  const back = () => {
    setTried(false);
    setStep((s) => s - 1);
  };
  const create = () =>
    run(async () => {
      if (!registered) {
        await api.registerAsset(ids.asset, { kind: "host", namespace: group, externalIdentity: name, displayHandle: displayName });
        setRegistered(true);
      }
      await api.reviseScope(ids.asset, ids.scope, {
        revision: 1,
        selectorHandles: folders.map((f) => f.handle),
        detectors: hostDetectors.filter((d) => detectors.has(d.id)).map((d) => d.id),
        ...scheduleFields(schedule),
      });
      onChanged();
      setStep(install);
      return "";
    });

  const toggle = (id: string, on: boolean) =>
    setDetectors((cur) => {
      const out = new Set(cur);
      if (on) out.add(id);
      else out.delete(id);
      return out;
    });

  const form = (body: ReactNode) => (
    <form onSubmit={next} noValidate>
      <Stack>
        {body}
        {tried && problems[step] && <Banner tone="error">{problems[step]}</Banner>}
        <Inline>
          {step > 0 && <Button onClick={back}>{text.back}</Button>}
          <Button type="submit" variant="primary">
            {text.next}
          </Button>
        </Inline>
      </Stack>
    </form>
  );

  return (
    <Card title={text.title} id="add-host-title" action={<Button onClick={onClose}>{step >= install ? text.done : text.cancel}</Button>}>
      <Stack gap="5">
        <Steps label={text.stepsLabel} titles={text.steps} current={step} />
        <Section title={text.steps[step] ?? ""} level={3} headingRef={heading}>
          {step === 0 &&
            form(
              <>
                <Field
                  label={text.hostName}
                  value={name}
                  onChange={setName}
                  invalid={tried && !isToken(name)}
                  hint={text.hostNameHint}
                  disabled={registered}
                />
                <Field
                  label={text.displayName}
                  value={title}
                  onChange={setTitle}
                  invalid={tried && badTitle}
                  hint={text.displayNameHint}
                  disabled={registered}
                />
                <Field
                  label={text.group}
                  value={group}
                  onChange={setGroup}
                  invalid={tried && !isToken(group)}
                  hint={text.groupHint}
                  disabled={registered}
                />
              </>,
            )}
          {step === 1 &&
            form(
              <>
                <FieldGroup legend={scopeText.lookFor} invalid={tried && detectors.size === 0}>
                  {hostDetectors.map((d) => (
                    <CheckField
                      key={d.id}
                      label={d.label}
                      description={d.description}
                      checked={detectors.has(d.id)}
                      onChange={(on) => toggle(d.id, on)}
                    />
                  ))}
                </FieldGroup>
                <Schedule value={schedule} onChange={setSchedule} />
              </>,
            )}
          {step === 2 &&
            form(
              <>
                <Text>{text.policy}</Text>
                <SelectField
                  label={text.where}
                  value={place}
                  options={Object.entries(text.places).map(([value, label]) => ({ value, label }))}
                  onChange={(v) => setPlace(v as Place)}
                  hint={place === "usual" ? text.usualHint : place === "etc" ? text.etcHint : text.ownHint}
                />
                {place === "own" && <FolderRows folders={own} onChange={setOwn} tried={tried} />}
                <Suggestions
                  folders={folders}
                  detectors={detectors}
                  onAdd={(f) => {
                    setOwn([...folders, f]);
                    setPlace("own");
                  }}
                />
                <CodeBlock title={text.policyPath} label={text.policyLabel} text={policyJSON(folders, place === "usual")} />
              </>,
            )}
          {step === review && (
            <Stack>
              <DescriptionList
                facts={[
                  {
                    label: text.host,
                    value: (
                      <>
                        {displayName} <Muted>{displayName === name ? text.inGroup(group) : text.namedInGroup(name, group)}</Muted>
                      </>
                    ),
                  },
                  {
                    label: text.looksFor,
                    value: hostDetectors
                      .filter((d) => detectors.has(d.id))
                      .map((d) => detectorLabel(d.id))
                      .join(", "),
                  },
                  { label: text.scanned, value: `${scheduleText(schedule)}. ${freshnessText(schedule.freshnessHours)}` },
                  {
                    label: text.folders,
                    value: `${place === "usual" ? `${text.usualFolders(folders.length)}: ` : ""}${folders.map((f) => `${f.handle} (${f.root})`).join(", ")}`,
                  },
                  {
                    label: text.details,
                    value: (
                      <>
                        {contextSummary(undescribed)} <Muted>{text.detailsHelp}</Muted>
                      </>
                    ),
                  },
                ]}
              />
              <Inline>
                <Button onClick={back} disabled={outcome.busy}>
                  {text.back}
                </Button>
                <Button variant="primary" onClick={create} disabled={outcome.busy}>
                  {text.create}
                </Button>
              </Inline>
              <OutcomeLine outcome={outcome} />
            </Stack>
          )}
          {step >= install && (
            <Stack>
              {step === install && <Banner tone="success">{text.added(displayName)}</Banner>}
              <Enrollment
                assetId={ids.asset}
                selectors={place === "usual" ? "" : selectorFlags(folders)}
                onEnrolled={() => {
                  onChanged();
                  setStep(firstScan);
                }}
              />
            </Stack>
          )}
        </Section>
      </Stack>
    </Card>
  );
}

function foldersProblem(folders: Folder[]): string {
  // Remove is disabled on the last folder, so there is always one.
  for (const f of folders) {
    const p = folderProblem(f);
    if (p) return p;
  }
  if (new Set(folders.map((f) => f.handle)).size !== folders.length) return text.sameName;
  const both = overlapping(folders);
  return both ? text.overlap(both[0].root, both[1].root) : "";
}

function FolderRows({ folders, onChange, tried }: { folders: Folder[]; onChange: (f: Folder[]) => void; tried: boolean }) {
  const set = (i: number, f: Folder) => onChange(folders.map((x, j) => (j === i ? f : x)));
  return (
    <FieldGroup legend={text.folders}>
      {folders.map((f, i) => (
        // Rows hold no state of their own: every field is controlled from folders.
        // oxlint-disable-next-line react/no-array-index-key
        <Inline key={i} align="end" wrap={false}>
          <Field
            label={text.folderName}
            value={f.handle}
            onChange={(v) => set(i, { ...f, handle: v })}
            invalid={tried && (!isToken(f.handle) || folders.findIndex((x) => x.handle === f.handle) !== i)}
          />
          <Field
            label={text.folderRoot}
            value={f.root}
            onChange={(v) => set(i, { ...f, root: v })}
            invalid={tried && folderProblem({ handle: "x", root: f.root }) !== ""}
          />
          <Button
            onClick={() => onChange(folders.filter((_, j) => j !== i))}
            aria-label={text.removeFolder(f.handle || i + 1)}
            disabled={folders.length === 1}
          >
            {text.remove}
          </Button>
        </Inline>
      ))}
      <div>
        <Button icon="plus" onClick={() => onChange([...folders, { handle: "", root: "" }])}>
          {text.addFolder}
        </Button>
      </div>
    </FieldGroup>
  );
}

// Suggestions offers the folder a ticked detector needs, once.
function Suggestions({ folders, detectors, onAdd }: { folders: Folder[]; detectors: Set<string>; onAdd: (f: Folder) => void }) {
  const missing = hostDetectors.flatMap((d) =>
    d.needs && detectors.has(d.id) && !folders.some((f) => f.root === d.needs?.root) ? [{ id: d.id, label: d.label, needs: d.needs }] : [],
  );
  if (missing.length === 0) return null;
  return (
    <List
      items={missing.map(({ id, label, needs }) => ({
        key: id,
        body: (
          <Inline between>
            <span>{text.needs(label, needs.why, needs.root)}</span>
            <Button onClick={() => onAdd({ handle: needs.handle, root: needs.root })}>{text.addRoot(needs.root)}</Button>
          </Inline>
        ),
      }))}
    />
  );
}
