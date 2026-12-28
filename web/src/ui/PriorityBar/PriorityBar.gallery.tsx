import { PriorityBar } from "..";

export default function Gallery() {
  return (
    <PriorityBar
      counts={[
        { key: "high", count: 3 },
        { key: "medium", count: 5 },
        { key: "low", count: 8 },
        { key: "unknown", count: 2 },
      ]}
    />
  );
}
