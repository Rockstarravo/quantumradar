import { afterEach, expect, it, vi } from "vitest";
import { cleanup, fireEvent, render, screen } from "@testing-library/react";
import { Pagination } from "./Pagination";

afterEach(cleanup);

it("offers only the pages there are", () => {
  const next = vi.fn();
  render(<Pagination page={1} onNext={next} />);
  expect(screen.getByRole("navigation", { name: "Pages" }).textContent).toContain("Page 1");
  expect(screen.getByRole("button", { name: "Previous" }).hasAttribute("disabled")).toBe(true);
  fireEvent.click(screen.getByRole("button", { name: "Next" }));
  expect(next).toHaveBeenCalledTimes(1);
});
