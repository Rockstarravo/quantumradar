import { useEffect, useId, useRef, useState, type FormEvent } from "react";
import { api, isDisplayName, isToken, tidyName } from "../api";
import { Field } from "../Field";
import { folderProblem, hostDetectors, overlapping, policyJSON, selectorFlags, type Folder } from "../hostScope";
import { OutcomeLine, useAction } from "../useAction";
import { CopyButton } from "../CopyButton";
import { Enrollment } from "./Enrollment";

const stepTitles = ["Name the host", "What to look for", "Where to look", "Review", "Install the collector"];

export const freshnessChoices = [
  { hours: 6, label: "Every 6 hours" },
  { hours: 12, label: "Every 12 hours" },
  { hours: 24, label: "Every day" },
  { hours: 168, label: "Every week" },
];

// AddHost walks an operator through a new host: its name, what to look
// for, which folders to read, then enrollment. It registers the host and
// its first scope with IDs chosen once, so sending again after a lost
// answer replays instead of creating a second host.
export function AddHost({ onChanged, onClose }: { onChanged: () => void; onClose: () => void }) {
  const [step, setStep] = useState(0);
  const [ids] = useState(() => ({ asset: crypto.randomUUID(), scope: crypto.randomUUID() }));
  const [name, setName] = useState("");
  const [title, setTitle] = useState("");
  const [group, setGroup] = useState("default");
  const [detectors, setDetectors] = useState(() => new Set(hostDetectors.filter((d) => d.byDefault).map((d) => d.id)));
  const [freshness, setFreshness] = useState(24);
  const [folders, setFolders] = useState<Folder[]>([{ handle: "etc", root: "/etc" }]);
  const [tried, setTried] = useState(false);
  // Once the host is registered, its name and group are fixed: the same
  // ID with another name would be refused.
  const [registered, setRegistered] = useState(false);
  const [outcome, run] = useAction();
  const heading = useRef<HTMLHeadingElement>(null);
  const scanId = useId();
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
    !isToken(name)
      ? "Enter the host's name: letters, digits and _ . : - only."
      : badTitle
        ? "The display name has a character it may not hold, or is too long."
        : !isToken(group)
          ? "The group uses letters, digits and _ . : - only."
          : "",
    detectors.size === 0 ? "Choose at least one thing to look for." : "",
    foldersProblem(folders),
    "",
    "",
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
        freshnessHours: freshness,
      });
      onChanged();
      setStep(4);
      return "";
    });

  const toggle = (id: string, on: boolean) =>
    setDetectors((cur) => {
      const out = new Set(cur);
      if (on) out.add(id);
      else out.delete(id);
      return out;
    });

  return (
    <section className="panel wizard" aria-labelledby="add-host-title">
      <div className="wizard-head">
        <h2 id="add-host-title">Add a host</h2>
        <button type="button" onClick={onClose}>
          {step === 4 ? "Done" : "Cancel"}
        </button>
      </div>
      <ol className="steps" aria-label="Steps">
        {stepTitles.map((t, i) => (
          <li key={t} className={i < step ? "done" : i === step ? "current" : undefined} aria-current={i === step ? "step" : undefined}>
            {t}
          </li>
        ))}
      </ol>
      <h3 ref={heading} tabIndex={-1}>
        {stepTitles[step]}
      </h3>

      {step === 0 && (
        <form className="grid" onSubmit={next} noValidate>
          <Field
            label="Host name"
            value={name}
            onChange={setName}
            invalid={tried && !isToken(name)}
            hint="The machine's own name, such as web-1."
            disabled={registered}
          />
          <Field
            label="Display name (optional)"
            value={title}
            onChange={setTitle}
            invalid={tried && badTitle}
            hint="How it appears in QuantumRadar; spaces are fine, such as Web server 1. Left empty, the host name is used."
            disabled={registered}
          />
          <Field
            label="Group"
            value={group}
            onChange={setGroup}
            invalid={tried && !isToken(group)}
            hint="Hosts with the same name must be in different groups."
            disabled={registered}
          />
          <StepButtons tried={tried} problem={problems[0]!} />
        </form>
      )}

      {step === 1 && (
        <form className="grid" onSubmit={next} noValidate>
          <fieldset className="checks">
            <legend>Look for</legend>
            {hostDetectors.map((d) => (
              <label key={d.id} className="check">
                <input type="checkbox" checked={detectors.has(d.id)} onChange={(e) => toggle(d.id, e.target.checked)} />
                <span>
                  <strong>{d.label}</strong>
                  <small className="muted">{d.description}</small>
                </span>
              </label>
            ))}
          </fieldset>
          <div className="field">
            <label htmlFor={scanId}>Scan</label>
            <select id={scanId} value={freshness} onChange={(e) => setFreshness(Number(e.target.value))} aria-describedby={`${scanId}-hint`}>
              {freshnessChoices.map((c) => (
                <option key={c.hours} value={c.hours}>
                  {c.label}
                </option>
              ))}
            </select>
            <small id={`${scanId}-hint`} className="muted">
              A host not scanned this often shows as stale.
            </small>
          </div>
          <StepButtons tried={tried} problem={problems[1]!} onBack={back} />
        </form>
      )}

      {step === 2 && (
        <form className="grid" onSubmit={next} noValidate>
          <p>
            The collector reads only the folders the host itself allows, in its <code>policy.json</code>. QuantumRadar sees each folder's name, never
            its path.
          </p>
          <FolderRows folders={folders} onChange={setFolders} tried={tried} />
          <Suggestions folders={folders} detectors={detectors} onAdd={(f) => setFolders((cur) => [...cur, f])} />
          <PolicyPreview folders={folders} />
          <StepButtons tried={tried} problem={problems[2]!} onBack={back} />
        </form>
      )}

      {step === 3 && (
        <div>
          <dl>
            <dt>Host</dt>
            <dd>
              {displayName} <span className="muted">{displayName === name ? `in group ${group}` : `(${name}, in group ${group})`}</span>
            </dd>
            <dt>Looks for</dt>
            <dd>
              {hostDetectors
                .filter((d) => detectors.has(d.id))
                .map((d) => d.label)
                .join(", ")}
            </dd>
            <dt>Scans</dt>
            <dd>{freshnessChoices.find((c) => c.hours === freshness)?.label.toLowerCase()}</dd>
            <dt>Folders</dt>
            <dd>{folders.map((f) => `${f.handle} (${f.root})`).join(", ")}</dd>
          </dl>
          <p className="actions">
            <button type="button" onClick={back} disabled={outcome.busy}>
              Back
            </button>
            <button type="button" className="primary" onClick={create} disabled={outcome.busy}>
              Add the host
            </button>
          </p>
          <OutcomeLine outcome={outcome} />
        </div>
      )}

      {step === 4 && (
        <div>
          <p role="status">
            <strong>{displayName}</strong> is added. Install a collector on it to start scanning.
          </p>
          <Enrollment assetId={ids.asset} selectors={selectorFlags(folders)} onEnrolled={onChanged} heading={false} />
        </div>
      )}
    </section>
  );
}

function foldersProblem(folders: Folder[]): string {
  // Remove is disabled on the last folder, so there is always one.
  for (const f of folders) {
    const p = folderProblem(f);
    if (p) return p;
  }
  if (new Set(folders.map((f) => f.handle)).size !== folders.length) return "Give each folder its own name.";
  const both = overlapping(folders);
  if (both) return `${both[0].root} and ${both[1].root} overlap; files would be counted twice. Keep one.`;
  return "";
}

function StepButtons({ tried, problem, onBack }: { tried: boolean; problem: string; onBack?: () => void }) {
  return (
    <>
      {tried && problem && (
        <p className="error" role="alert">
          {problem}
        </p>
      )}
      <p className="actions">
        {onBack && (
          <button type="button" onClick={onBack}>
            Back
          </button>
        )}
        <button type="submit" className="primary">
          Next
        </button>
      </p>
    </>
  );
}

function FolderRows({ folders, onChange, tried }: { folders: Folder[]; onChange: (f: Folder[]) => void; tried: boolean }) {
  const set = (i: number, f: Folder) => onChange(folders.map((x, j) => (j === i ? f : x)));
  return (
    <fieldset className="folders">
      <legend>Folders</legend>
      {folders.map((f, i) => (
        // Rows hold no state of their own: every field is controlled from folders.
        // oxlint-disable-next-line react/no-array-index-key
        <div key={i} className="folder-row">
          <Field
            label="Name"
            value={f.handle}
            onChange={(v) => set(i, { ...f, handle: v })}
            invalid={tried && (!isToken(f.handle) || folders.findIndex((x) => x.handle === f.handle) !== i)}
          />
          <Field
            label="Folder on the host"
            value={f.root}
            onChange={(v) => set(i, { ...f, root: v })}
            invalid={tried && folderProblem({ handle: "x", root: f.root }) !== ""}
          />
          <button
            type="button"
            onClick={() => onChange(folders.filter((_, j) => j !== i))}
            aria-label={`Remove folder ${f.handle || i + 1}`}
            disabled={folders.length === 1}
          >
            Remove
          </button>
        </div>
      ))}
      <p>
        <button type="button" onClick={() => onChange([...folders, { handle: "", root: "" }])}>
          Add a folder
        </button>
      </p>
    </fieldset>
  );
}

// Suggestions offers the folder a ticked detector needs, once.
function Suggestions({ folders, detectors, onAdd }: { folders: Folder[]; detectors: Set<string>; onAdd: (f: Folder) => void }) {
  const missing = hostDetectors.filter((d) => d.needs && detectors.has(d.id) && !folders.some((f) => f.root === d.needs!.root));
  if (missing.length === 0) return null;
  return (
    <ul className="plain">
      {missing.map((d) => (
        <li key={d.id}>
          {d.label} needs {d.needs!.why} in <code>{d.needs!.root}</code>.{" "}
          <button type="button" onClick={() => onAdd({ handle: d.needs!.handle, root: d.needs!.root })}>
            Add {d.needs!.root}
          </button>
        </li>
      ))}
    </ul>
  );
}

function PolicyPreview({ folders }: { folders: Folder[] }) {
  const text = policyJSON(folders);
  return (
    <div>
      <div className="code-head">
        <span>
          <code>/etc/quantumradar/policy.json</code> on the host
        </span>
        <CopyButton text={text} />
      </div>
      {/* Focusable, so a keyboard can scroll a line wider than the screen. */}
      <pre className="code" role="region" aria-label="policy.json" tabIndex={0}>
        {text}
      </pre>
    </div>
  );
}
