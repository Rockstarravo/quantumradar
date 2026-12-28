import { afterEach, expect, it, vi } from "vitest";
import { cleanup, fireEvent, render, screen } from "@testing-library/react";
import { FilterBar } from "./FilterBar";

afterEach(cleanup);

it("searches, narrows by a choice, and shows what is active as chips", () => {
  const typed = vi.fn();
  const chosen = vi.fn();
  const removed = vi.fn();
  const cleared = vi.fn();
  render(
    <FilterBar
      label="Filter findings"
      search={{ label: "Search", value: "", onChange: typed }}
      selects={[
        {
          label: "Priority",
          value: "",
          options: [
            { value: "", label: "Any" },
            { value: "high", label: "High" },
          ],
          onChange: chosen,
        },
      ]}
      active={[{ label: "Priority", value: "High", onRemove: removed }]}
      onClear={cleared}
    />,
  );
  expect(screen.getByRole("search", { name: "Filter findings" })).toBeTruthy();
  fireEvent.change(screen.getByLabelText("Search"), { target: { value: "tls" } });
  fireEvent.change(screen.getByLabelText("Priority"), { target: { value: "high" } });
  fireEvent.click(screen.getByRole("button", { name: "Remove filter Priority: High" }));
  fireEvent.click(screen.getByRole("button", { name: "Clear filters" }));
  expect(typed).toHaveBeenCalledWith("tls");
  expect(chosen).toHaveBeenCalledWith("high");
  expect(removed).toHaveBeenCalledTimes(1);
  expect(cleared).toHaveBeenCalledTimes(1);
});

it("shows no chips when nothing is active", () => {
  render(<FilterBar label="Filter" selects={[]} onClear={() => undefined} />);
  expect(screen.queryByRole("group")).toBeNull();
  expect(screen.queryByRole("searchbox")).toBeNull();
});
