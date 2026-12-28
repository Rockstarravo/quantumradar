import { CountList, PriorityBadge, RatingBadge, Stack } from "..";

export default function Gallery() {
  return (
    <Stack>
      <CountList
        label="Findings by rating"
        items={[
          { key: "broken", count: 1, badge: <RatingBadge rating="broken" />, href: "#broken" },
          { key: "acceptable", count: 1200, badge: <RatingBadge rating="acceptable" /> },
        ]}
      />
      <CountList
        label="Findings on web-1"
        inline
        items={[
          { key: "high", count: 3, badge: <PriorityBadge level="high" /> },
          { key: "low", count: 8, badge: <PriorityBadge level="low" /> },
        ]}
      />
    </Stack>
  );
}
