import { Inline, StateBadge } from "..";

export default function Gallery() {
  return (
    <>
      <Inline gap="4">
        <StateBadge state="ok">Healthy</StateBadge>
        <StateBadge state="warn">Late</StateBadge>
        <StateBadge state="bad">Offline</StateBadge>
        <StateBadge state="running">Updating findings</StateBadge>
        <StateBadge state="muted">Never connected</StateBadge>
      </Inline>
    </>
  );
}
