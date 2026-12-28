import { afterEach, expect, it, vi } from "vitest";
import { cleanup, fireEvent, render, screen } from "@testing-library/react";
import { Tabs } from "./Tabs";

afterEach(cleanup);

const tabs = [
  { key: "one", label: "One", content: "first" },
  { key: "two", label: "Two", content: "second", disabled: true },
  { key: "three", label: "Three", content: "third" },
];

it("shows the current tab's panel and moves with the keyboard, past a disabled tab", () => {
  const change = vi.fn();
  render(<Tabs label="Views" tabs={tabs} current="one" onChange={change} />);
  expect(screen.getByRole("tabpanel", { name: "One" }).textContent).toBe("first");
  const one = screen.getByRole("tab", { name: "One" });
  expect(one.getAttribute("aria-selected")).toBe("true");
  for (const key of ["ArrowRight", "ArrowLeft", "End", "Home", "a"]) fireEvent.keyDown(one, { key });
  expect(change.mock.calls).toEqual([["three"], ["three"], ["three"], ["one"]]);
  fireEvent.click(screen.getByRole("tab", { name: "Three" }));
  expect(change).toHaveBeenLastCalledWith("three");
});
