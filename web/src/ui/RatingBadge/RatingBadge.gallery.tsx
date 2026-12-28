import { Inline, RatingBadge } from "..";

export default function Gallery() {
  return (
    <Inline>
      {["broken", "disallowed", "deprecated", "acceptable"].map((rating) => (
        <RatingBadge key={rating} rating={rating} source="NIST" />
      ))}
      <RatingBadge rating="unknown" />
      <RatingBadge rating="none">BSI: Not covered</RatingBadge>
    </Inline>
  );
}
