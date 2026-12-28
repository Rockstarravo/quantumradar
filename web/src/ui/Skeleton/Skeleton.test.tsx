import { afterEach, expect, it } from "vitest";
import { cleanup, render, screen } from "@testing-library/react";
import { Skeleton } from "./Skeleton";

afterEach(cleanup);

it("says once that something is loading and hides its lines", () => {
  render(<Skeleton lines={2} />);
  const status = screen.getByRole("status");
  expect(status.textContent).toBe("Loading…");
  expect(status.querySelectorAll("[data-skeleton][aria-hidden=true]")).toHaveLength(2);
});
