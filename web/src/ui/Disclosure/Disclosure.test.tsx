import { afterEach, expect, it } from "vitest";
import { cleanup, render, screen } from "@testing-library/react";
import { Disclosure } from "./Disclosure";

afterEach(cleanup);

it("is closed until it is asked for", () => {
  render(<Disclosure title="Technical details">IDs</Disclosure>);
  const title = screen.getByText("Technical details");
  expect(title.tagName).toBe("SUMMARY");
  expect(title.closest("details")?.open).toBe(false);
  expect(screen.getByText("IDs")).toBeTruthy();
});
