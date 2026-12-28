import { afterEach, expect, it } from "vitest";
import { cleanup, render } from "@testing-library/react";
import { PriorityBar } from "./PriorityBar";

afterEach(cleanup);

it("gives each priority its share, in order, and leaves out empty ones", () => {
  const { container } = render(
    <PriorityBar
      counts={[
        { key: "high", count: 1 },
        { key: "medium", count: 0 },
        { key: "low", count: 3 },
      ]}
    />,
  );
  const parts = [...container.querySelectorAll("rect")].map((r) => [r.dataset.part, r.getAttribute("x"), r.getAttribute("width")]);
  expect(parts).toEqual([
    ["high", "0", "25"],
    ["low", "25", "75"],
  ]);
  expect(container.querySelector("[style]")).toBeNull();
});

it("is empty when nothing is counted", () => {
  const { container } = render(<PriorityBar counts={[{ key: "high", count: 0 }]} />);
  expect(container.querySelectorAll("rect")).toHaveLength(0);
});
