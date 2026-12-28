import { afterEach, expect, it } from "vitest";
import { cleanup, render, screen } from "@testing-library/react";
import { RatingBadge } from "../RatingBadge/RatingBadge";
import ratingCSS from "../RatingBadge/RatingBadge.module.css?raw";
import priorityCSS from "./PriorityBadge.module.css?raw";
import { PriorityBadge } from "./PriorityBadge";

afterEach(cleanup);

it("says the priority with its own icon, so colour is never the only signal", () => {
  render(["high", "medium", "low", "unknown", "pending", "brand_new"].map((level) => <PriorityBadge key={level} level={level} />));
  const shown = ["High", "Medium", "Low", "Unknown", "Not ranked yet", "brand_new"].map((word) =>
    screen.getByText(word).querySelector("[data-icon]")?.getAttribute("data-icon"),
  );
  expect(shown).toEqual(["signal-high", "signal-medium", "signal-low", "circle-question-mark", "loader-circle", "circle-question-mark"]);
});

it("never looks like a rating: a rating is outlined and has no icon", () => {
  render(
    <>
      <PriorityBadge level="high" />
      <RatingBadge rating="disallowed" />
    </>,
  );
  expect(screen.getByText("High").querySelector("svg")).toBeTruthy();
  expect(screen.getByText("Disallowed").querySelector("svg")).toBeNull();
  const rule = (css: string, name: string) => new RegExp(`\\.${name} \\{([^}]*)\\}`).exec(css)?.[1] ?? "";
  expect(rule(priorityCSS, "badge")).toContain("background:");
  expect(rule(priorityCSS, "badge")).not.toContain("border:");
  expect(rule(ratingCSS, "badge")).toContain("border:");
  expect(rule(ratingCSS, "badge")).not.toContain("background:");
});
