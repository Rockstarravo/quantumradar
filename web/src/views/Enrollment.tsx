import { useState } from "react";
import { api, type EnrollmentGrant } from "../api";
import { Time } from "../Status";
import { OutcomeLine, useAction } from "../useAction";

export function Enrollment({ assetId }: { assetId: string }) {
  // The authorization is shown once, kept only in this component's memory,
  // and dropped when hidden, revoked or the panel closes.
  const [grant, setGrant] = useState<EnrollmentGrant | null>(null);
  const [outcome, run] = useAction();
  const issue = () =>
    run(async () => {
      setGrant(await api.issueEnrollment(assetId));
      return "";
    });
  const revoke = (g: EnrollmentGrant) =>
    run(async () => {
      const ack = await api.revokeEnrollment(assetId, g.enrollmentId);
      setGrant(null);
      return ack.replayed ? "The enrollment was already revoked." : "The enrollment is revoked.";
    });
  return (
    <div>
      <h3>Enrollment</h3>
      {grant ? (
        <div role="region" aria-label="New enrollment">
          <p>
            Give this authorization to whoever installs the collector, over a trusted channel. It is shown only this once, works once, and expires at{" "}
            <Time value={grant.expiresAt} />.
          </p>
          <code className="secret">{grant.authorization}</code>
          <p>
            <button type="button" onClick={() => setGrant(null)}>
              Hide it
            </button>{" "}
            <button type="button" disabled={outcome.busy} onClick={() => revoke(grant)}>
              Revoke it
            </button>
          </p>
        </div>
      ) : (
        <button type="button" disabled={outcome.busy} onClick={issue}>
          Issue an enrollment
        </button>
      )}
      <OutcomeLine outcome={outcome} />
    </div>
  );
}
