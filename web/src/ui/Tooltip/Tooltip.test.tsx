import { afterEach, expect, it } from "vitest";
import { cleanup, fireEvent, render, screen } from "@testing-library/react";
import { Tooltip } from "./Tooltip";

afterEach(cleanup);

it("explains its control on hover and focus, and hides on Escape", () => {
  render(
    <Tooltip text="Three bars: fix first.">
      {(props) => (
        <button {...props} type="button">
          Priority
        </button>
      )}
    </Tooltip>,
  );
  const button = screen.getByRole("button", { name: "Priority" });
  const tip = document.getElementById(button.getAttribute("aria-describedby")!)!;
  expect(tip.textContent).toBe("Three bars: fix first.");
  expect(tip.hidden).toBe(true);
  fireEvent.mouseEnter(button.parentElement!);
  expect(tip.hidden).toBe(false);
  fireEvent.mouseLeave(button.parentElement!);
  expect(tip.hidden).toBe(true);
  fireEvent.focus(button);
  expect(tip.hidden).toBe(false);
  fireEvent.keyDown(button, { key: "a" });
  expect(tip.hidden).toBe(false);
  fireEvent.keyDown(button, { key: "Escape" });
  expect(tip.hidden).toBe(true);
  fireEvent.focus(button);
  fireEvent.blur(button);
  expect(tip.hidden).toBe(true);
});
