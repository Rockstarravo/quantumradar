import { afterEach, expect, it, vi } from "vitest";
import { cleanup, render, screen, within } from "@testing-library/react";
import { Checklist, Steps } from "./Steps";

afterEach(cleanup);

it("marks the step a flow is at", () => {
  render(<Steps label="Steps" titles={["Name", "Folders", "Review"]} current={1} />);
  expect(screen.getByRole("listitem", { current: "step" }).textContent).toBe("Folders");
  const [first, , last] = screen.getAllByRole("listitem");
  expect(first?.querySelector("[data-icon=check]")).toBeTruthy();
  expect(last?.querySelector("svg")).toBeNull();
});

it("offers an action only for the next task, and says how each stands", () => {
  const action = vi.fn((key: string) => <a href="#go">{key}</a>);
  render(
    <Checklist
      label="Get started"
      action={action}
      tasks={[
        { key: "host", title: "Add a host", detail: "Name it.", done: true },
        { key: "collector", title: "Install a collector", detail: "Run it.", done: false },
        { key: "scan", title: "Check the scan", detail: "Wait.", done: false },
      ]}
    />,
  );
  expect(screen.getAllByRole("listitem").map((li) => li.textContent)).toEqual([
    "Add a host Done",
    "Install a collector Next stepRun it.collector",
    "Check the scan To doWait.",
  ]);
  expect(within(screen.getByRole("listitem", { current: "step" })).getByRole("link")).toBeTruthy();
  expect(action.mock.calls).toEqual([["collector"]]);
});
