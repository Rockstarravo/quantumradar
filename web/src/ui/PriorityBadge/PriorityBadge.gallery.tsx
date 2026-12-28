import { Inline, PriorityBadge } from "..";

export default function Gallery() {
  return (
    <Inline>
      {["high", "medium", "low", "unknown", "pending"].map((level) => (
        <PriorityBadge key={level} level={level} />
      ))}
    </Inline>
  );
}
