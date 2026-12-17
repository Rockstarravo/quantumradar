import { useEffect, useRef, useState } from "react";
import { ApiError, api, describe, type EnrollmentStatus } from "../api";
import { CopyButton } from "../CopyButton";
import { Field } from "../Field";
import { caFile, installCommand, releasePattern, remaining, serverPattern, usableCA, type InstallSettings } from "../install";
import { OutcomeLine, useAction } from "../useAction";
import { usePoll } from "../usePoll";
import { Confirm } from "../Confirm";
import { SignInLink } from "../signin";

// How long the authorization stays on the page, and how often the page
// asks whether the collector has enrolled.
export const secretMs = 60_000;
export const pollMs = 5_000;

type Shown = "secret" | "copied" | "cleared";

// Enrollment issues a one-use authorization for an asset, shows the
// command to install a collector on it, and waits until a collector uses
// the authorization. The server then assigns that collector to the asset.
//
// The authorization lives only in this component's state: it never goes
// into the URL, storage, a log or the command. It leaves the page once it
// is copied, after 60 seconds, or when the panel closes.
export function Enrollment({
  assetId,
  selectors = "",
  onEnrolled,
  heading = true,
}: {
  assetId: string;
  selectors?: string;
  onEnrolled?: () => void;
  // False where the page already says what this is.
  heading?: boolean;
}) {
  const [settings, setSettings] = useState<InstallSettings>({ server: "", ca: "", release: "" });
  const [server, setServer] = useState("");
  const [release, setRelease] = useState("");
  const [secret, setSecret] = useState<string | null>(null);
  const [shown, setShown] = useState<Shown>("secret");
  const [status, setStatus] = useState<EnrollmentStatus | null>(null);
  // The last background check that failed, kept whole so a lapsed session can offer sign-in.
  const [checkError, setCheckError] = useState<unknown>(null);
  const [now, setNow] = useState(() => Date.now());
  const [outcome, run] = useAction();
  const waiting = status?.state === "waiting";
  // The enrollment being waited for; replies about any other are dropped.
  const awaited = useRef<string | null>(null);

  useEffect(() => {
    let live = true;
    api
      .installSettings()
      .then((s) => {
        if (!live) return;
        setSettings(s);
        setServer((v) => v || s.server);
        setRelease((v) => v || s.release);
      })
      .catch(() => {
        // Without settings the user fills in the fields.
        if (live) setServer((v) => v || window.location.hostname);
      });
    return () => {
      live = false;
    };
  }, []);

  useEffect(() => {
    if (secret === null) return;
    const t = setTimeout(() => {
      setSecret(null);
      setShown("cleared");
    }, secretMs);
    return () => clearTimeout(t);
  }, [secret]);

  useEffect(() => {
    if (!waiting) return;
    const t = setInterval(() => setNow(Date.now()), 1000);
    return () => clearInterval(t);
  }, [waiting]);

  const check = () => {
    if (!status) return;
    const id = status.enrollmentId;
    api.enrollment(assetId, id).then(
      (s) => {
        if (awaited.current !== id) return;
        setCheckError(null);
        setStatus(s);
        if (s.state === "waiting") return;
        awaited.current = null;
        // Not shown once it stops waiting; dropped from memory as well.
        setSecret(null);
        if (s.state === "enrolled") onEnrolled?.();
      },
      (err) => {
        if (awaited.current === id) setCheckError(err);
      },
    );
  };
  usePoll(check, pollMs, waiting);

  const issue = () =>
    run(async () => {
      const g = await api.issueEnrollment(assetId);
      awaited.current = g.enrollmentId;
      setStatus({ enrollmentId: g.enrollmentId, state: "waiting", expiresAt: g.expiresAt, collectorId: null });
      setSecret(g.authorization);
      setShown("secret");
      setNow(Date.now());
      setCheckError(null);
      return "";
    });
  const revoke = (id: string) =>
    run(async () => {
      await api.revokeEnrollment(assetId, id);
      awaited.current = null;
      setSecret(null);
      setStatus((cur) => (cur ? { ...cur, state: "revoked" } : cur));
      return "";
    });
  const copySecret = async () => {
    if (secret === null) return;
    try {
      await navigator.clipboard.writeText(secret);
      setSecret(null);
      setShown("copied");
    } catch {
      // Left on the page to copy by hand; the timer still clears it.
    }
  };

  const command = installCommand(server, release, settings.ca, selectors);
  const left = status ? remaining(status.expiresAt, now) : "";

  return (
    <div className="enrollment">
      {heading && <h3>Install and enroll</h3>}
      {status?.state !== "enrolled" && (
        <>
          <form className="grid" onSubmit={(e) => e.preventDefault()} aria-label="Install settings">
            <Field
              label="Server address"
              value={server}
              onChange={setServer}
              invalid={!serverPattern.test(server)}
              hint="The host name or address the host uses to reach this server, without a port."
            />
            <Field
              label="Collector release"
              value={release}
              onChange={setRelease}
              invalid={!releasePattern.test(release)}
              hint="The release to install, such as v1.2.3."
            />
          </form>
          <div className="code-head">
            <span>Run on the host</span>
            <CopyButton text={command} label="Copy command" disabled={!command} />
          </div>
          {/* The command is focusable, so a keyboard can scroll a line wider than the screen. */}
          {command ? (
            <pre className="code" role="region" aria-label="Install command" tabIndex={0}>
              {command}
            </pre>
          ) : (
            <p className="muted">Fill in the server address and the collector release to see the command.</p>
          )}
          <p className="muted">
            {usableCA(settings.ca)
              ? `The command saves the server's CA certificate as ${caFile}, downloads the installer, checks it against the release's checksums and runs it.`
              : "First copy the server's CA certificate to the host as ca.pem (public/ca.pem in a quickstart). The command downloads the installer, checks it against the release's checksums and runs it."}{" "}
            The installer asks for the authorization without showing it.
          </p>
        </>
      )}

      {!status || status.state === "expired" || status.state === "revoked" ? (
        <>
          {status?.state === "expired" && <p role="alert">This enrollment expired before a collector used it. Issue a new one.</p>}
          {status?.state === "revoked" && <p role="status">The enrollment is revoked.</p>}
          <button type="button" className="primary" disabled={outcome.busy} onClick={issue}>
            {status ? "Issue a new enrollment" : "Issue an enrollment"}
          </button>
        </>
      ) : status.state === "waiting" ? (
        <div role="region" aria-label="Enrollment">
          {secret !== null ? (
            <>
              <p>When the installer asks, paste this authorization. It works once, and leaves this page when you copy it or after 60 seconds.</p>
              <div className="code-head">
                <code className="secret">{secret}</code>
                <button type="button" onClick={copySecret}>
                  Copy authorization
                </button>
              </div>
            </>
          ) : (
            <p className="muted">
              {shown === "copied"
                ? "The authorization is copied and cleared from this page. Paste it when the installer asks."
                : "The authorization was cleared from this page after 60 seconds. If you did not keep it, revoke this enrollment and issue a new one."}
            </p>
          )}
          <p className="waiting">
            <span className="spinner" aria-hidden="true" />
            <span role="status">Waiting for the collector to enroll…</span>{" "}
            <span className="muted">{left ? `Expires in ${left}.` : "Expiring now."}</span>
          </p>
          {checkError !== null && (
            <p className="muted">
              Could not check just now: {describe(checkError)}
              {checkError instanceof ApiError && checkError.status === 401 && (
                <>
                  {" "}
                  <SignInLink />
                </>
              )}
            </p>
          )}
          <Confirm
            label="Revoke it"
            question="Revoke this enrollment? The install command stops working, and you will need a new enrollment to add this host."
            action="Revoke enrollment"
            disabled={outcome.busy}
            onConfirm={() => void revoke(status.enrollmentId)}
          />
        </div>
      ) : (
        <div className="done-note" role="status">
          <p>
            <strong>Collector {status.collectorId?.slice(0, 8)} enrolled</strong> and is assigned to this host. It scans when its timer next runs.
          </p>
          <p>Check the first scan before treating this host as covered. Review any partial or failed scan before checking priorities.</p>
          <a className="button" href={`#/scan?assetId=${assetId}`}>
            Check this host’s scans
          </a>
          <a className="button" href={`#/findings?assetId=${assetId}`}>
            Review this host’s findings
          </a>
          <a className="button" href="#/collectors">
            See collectors
          </a>
        </div>
      )}
      <OutcomeLine outcome={outcome} />
    </div>
  );
}
