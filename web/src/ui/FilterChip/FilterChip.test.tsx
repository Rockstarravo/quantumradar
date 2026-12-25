import { afterEach, expect, it, vi } from "vitest";
import { cleanup, fireEvent, render, screen } from "@testing-library/react";
import { FilterChip } from "./FilterChip";

afterEach(cleanup);

it("names the filter it removes", () => {
  const remove = vi.fn();
  render(<FilterChip label="Host" value="web-1" onRemove={remove} />);
  const chip = screen.getByRole("button", { name: "Remove filter Host: web-1" });
  expect(chip.textContent).toBe("Host: web-1");
  fireEvent.click(chip);
  expect(remove).toHaveBeenCalledTimes(1);
});
