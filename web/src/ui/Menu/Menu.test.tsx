import { afterEach, expect, it, vi } from "vitest";
import { cleanup, fireEvent, render, screen } from "@testing-library/react";
import { Menu } from "./Menu";

afterEach(cleanup);

const open = () => fireEvent.click(screen.getByRole("button", { name: "More" }));

it("opens a list of links and actions, and closes on a choice", () => {
  const act = vi.fn();
  render(
    <Menu
      label="More"
      trigger="…"
      items={[
        { label: "Open", href: "#/scan" },
        { label: "Remove", icon: "x", onSelect: act },
      ]}
    />,
  );
  const button = screen.getByRole("button", { name: "More" });
  expect(button.getAttribute("aria-expanded")).toBe("false");
  open();
  expect(button.getAttribute("aria-expanded")).toBe("true");
  expect(document.getElementById(button.getAttribute("aria-controls")!)?.tagName).toBe("UL");
  fireEvent.click(screen.getByRole("button", { name: "Remove" }));
  expect(act).toHaveBeenCalledTimes(1);
  // What the choice opens can give focus back to the menu's button.
  expect(document.activeElement).toBe(button);
  expect(screen.queryByRole("list")).toBeNull();
  open();
  fireEvent.click(screen.getByRole("link", { name: "Open" }));
  expect(screen.queryByRole("list")).toBeNull();
});

it("closes on Escape with focus back on its button, without closing what is around it", () => {
  const around = vi.fn();
  document.addEventListener("keydown", around);
  render(<Menu label="More" trigger="…" items={[{ label: "Open", href: "#/scan" }]} />);
  const button = screen.getByRole("button", { name: "More" });
  fireEvent.keyDown(button, { key: "Escape" });
  expect(around).toHaveBeenCalledTimes(1);
  open();
  fireEvent.keyDown(screen.getByRole("link", { name: "Open" }), { key: "Escape" });
  document.removeEventListener("keydown", around);
  expect(around).toHaveBeenCalledTimes(1);
  expect(screen.queryByRole("list")).toBeNull();
  expect(document.activeElement).toBe(button);
});

it("closes when something outside is pressed or focused, not on a press inside", () => {
  render(
    <>
      <Menu label="More" trigger="…" items={[{ label: "Open", href: "#/scan" }]} />
      <button type="button">Elsewhere</button>
    </>,
  );
  open();
  fireEvent.mouseDown(screen.getByRole("list"));
  expect(screen.getByRole("list")).toBeTruthy();
  fireEvent.mouseDown(document.body);
  expect(screen.queryByRole("list")).toBeNull();
  open();
  fireEvent.focusIn(screen.getByRole("button", { name: "Elsewhere" }));
  expect(screen.queryByRole("list")).toBeNull();
});
