import { useEffect, useRef, useState } from "react";
import { ApiError, api, describe, type EnrollmentStatus } from "../api";
import { enrollText as text } from "../labels";
import { caFile, installCommand, releasePattern, remaining, serverPattern, usableCA, type InstallSettings } from "../install";
import { OutcomeLine, useAction } from "../useAction";
import { usePoll } from "../usePoll";
import { SignInLink } from "../signin";
import { Banner, Button, CodeBlock, Confirm, Field, Inline, Muted, Stack, Text } from "../ui";
import { FirstScan } from "./FirstScan";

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
export function Enrollment({ assetId, selectors = "", onEnrolled }: { assetId: string; selectors?: string; onEnrolled?: () => void }) {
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
  // Aborted when this is left, so a refused read is not tried again.
  const wanted = useRef<AbortSignal>(undefined);

  useEffect(() => {
    const left = new AbortController();
    const { signal } = left;
    wanted.current = signal;
    api
      .installSettings({ signal })
      .then((s) => {
        if (signal.aborted) return;
        setSettings(s);
        setServer((v) => v || s.server);
        setRelease((v) => v || s.release);
      })
      .catch(() => {
        // Without settings the user fills in the fields.
        if (!signal.aborted) setServer((v) => v || window.location.hostname);
      });
    return () => left.abort();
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
    api.enrollment(assetId, id, wanted.current).then(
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

  const again = !status || status.state === "expired" || status.state === "revoked";

  return (
    <Stack>
      {status?.state !== "enrolled" && (
        <>
          <form onSubmit={(e) => e.preventDefault()} aria-label={text.settings}>
            <Stack>
              <Field label={text.server} value={server} onChange={setServer} invalid={!serverPattern.test(server)} hint={text.serverHint} />
              <Field label={text.release} value={release} onChange={setRelease} invalid={!releasePattern.test(release)} hint={text.releaseHint} />
            </Stack>
          </form>
          {command ? (
            <CodeBlock title={text.run} label={text.command} text={command} copyLabel={text.copyCommand} />
          ) : (
            <Text tone="muted">{text.fillIn}</Text>
          )}
          <Text tone="muted">
            {usableCA(settings.ca) ? text.withCA(caFile) : text.withoutCA} {text.asks}
          </Text>
        </>
      )}

      {again && (
        <>
          {status?.state === "expired" && <Banner tone="error">{text.expired}</Banner>}
          {status?.state === "revoked" && <Banner>{text.revoked}</Banner>}
          <div>
            <Button variant="primary" disabled={outcome.busy} onClick={issue}>
              {status ? text.issueNew : text.issue}
            </Button>
          </div>
        </>
      )}
      {status?.state === "waiting" && (
        <div role="region" aria-label={text.region}>
          <Stack>
            {secret !== null ? (
              <>
                <Text>{text.paste}</Text>
                <Inline between>
                  <code data-secret>{secret}</code>
                  <Button onClick={copySecret}>{text.copyAuthorization}</Button>
                </Inline>
              </>
            ) : (
              <Text tone="muted">{shown === "copied" ? text.copied : text.cleared}</Text>
            )}
            <Inline>
              <Text live>{text.waiting}</Text>
              <Muted>{text.expiresIn(left)}</Muted>
            </Inline>
            {checkError !== null && (
              <Text tone="muted">
                {text.checkFailed} {describe(checkError)}
                {checkError instanceof ApiError && checkError.status === 401 && (
                  <>
                    {" "}
                    <SignInLink />
                  </>
                )}
              </Text>
            )}
            <div>
              <Confirm
                label={text.revoke}
                question={text.revokeAsk}
                action={text.revokeAction}
                disabled={outcome.busy}
                onConfirm={() => void revoke(status.enrollmentId)}
              />
            </div>
          </Stack>
        </div>
      )}
      {status?.state === "enrolled" && (
        <>
          <Banner tone="success">{text.enrolled}</Banner>
          <FirstScan assetId={assetId} />
        </>
      )}
      <OutcomeLine outcome={outcome} />
    </Stack>
  );
}
