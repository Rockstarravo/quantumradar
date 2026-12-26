import { afterEach, expect, it } from "vitest";
import { cleanup, render, screen } from "@testing-library/react";
import { RatingBadge } from "./RatingBadge";

afterEach(cleanup);

it("says the rating and its source, and keeps a word it does not know", () => {
  render(
    <>
      <RatingBadge rating="disallowed" source="NIST" />
      <RatingBadge rating="acceptable" help="Rated by BSI." />
      <RatingBadge rating="brand_new" />
      <RatingBadge rating="none">BSI: Not covered</RatingBadge>
    </>,
  );
  expect(screen.getByText("Disallowed · NIST").className).toMatch(/disallowed/);
  expect(screen.getByText("Acceptable").title).toBe("Rated by BSI.");
  expect(screen.getByText("brand_new").className).toMatch(/unknown/);
  expect(screen.getByText("BSI: Not covered").dataset.rating).toBe("none");
});
