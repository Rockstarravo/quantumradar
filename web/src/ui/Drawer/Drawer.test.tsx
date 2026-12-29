import { afterEach, expect, it, vi } from "vitest";
import { cleanup, fireEvent, render, screen } from "@testing-library/react";
import { Drawer } from "./Drawer";

afterEach(cleanup);

it("takes focus, keeps Tab inside, and gives focus back when it closes", () => {
  render(<button type="button">Opener</button>);
  const opener = screen.getByRole("button", { name: "Opener" });
  opener.focus();
  const close = vi.fn();
  const { unmount } = render(
    <Drawer title="web-1" onClose={close}>
      <button type="button">Last</button>
    </Drawer>,
  );
  expect(document.activeElement).toBe(screen.getByRole("heading", { name: "web-1" }));
  fireEvent.keyDown(document, { key: "Tab", shiftKey: true });
  expect(document.activeElement).toBe(screen.getByRole("button", { name: "Last" }));
  fireEvent.keyDown(document, { key: "Tab" });
  expect(document.activeElement).toBe(screen.getByRole("button", { name: "Close" }));
  fireEvent.keyDown(document, { key: "Escape" });
  expect(close).toHaveBeenCalledTimes(1);
  unmount();
  expect(document.activeElement).toBe(opener);
});

it("brings focus back inside when Tab is pressed after it was lost", () => {
  render(
    <Drawer title="web-1" onClose={() => {}}>
      <button type="button">Last</button>
    </Drawer>,
  );
  const lose = () => (document.activeElement as HTMLElement).blur();
  lose();
  fireEvent.keyDown(document, { key: "Tab" });
  expect(document.activeElement).toBe(screen.getByRole("button", { name: "Close" }));
  lose();
  fireEvent.keyDown(document, { key: "Tab", shiftKey: true });
  expect(document.activeElement).toBe(screen.getByRole("button", { name: "Last" }));
});

it("closes on a press outside, not inside, and leaves other keys alone", () => {
  const close = vi.fn();
  render(
    <Drawer title="web-1" onClose={close}>
      <p>Text</p>
    </Drawer>,
  );
  fireEvent.keyDown(document, { key: "a" });
  fireEvent.mouseDown(screen.getByText("Text"));
  expect(close).not.toHaveBeenCalled();
  fireEvent.mouseDown(screen.getByRole("presentation"));
  expect(close).toHaveBeenCalledTimes(1);
});

it("closes without an error when what opened it is gone", () => {
  const opener = render(<button type="button">Opener</button>);
  screen.getByRole("button", { name: "Opener" }).focus();
  const drawer = render(
    <Drawer title="web-1" onClose={() => {}}>
      Text
    </Drawer>,
  );
  opener.unmount();
  drawer.unmount();
  expect(document.activeElement).toBe(document.body);
});

it("ends at a closed disclosure, not at what is hidden in it", () => {
  render(
    <Drawer title="web-1" onClose={() => {}}>
      <details>
        <summary>More</summary>
        <button type="button">Hidden</button>
      </details>
    </Drawer>,
  );
  fireEvent.keyDown(document, { key: "Tab", shiftKey: true });
  expect(document.activeElement).toBe(screen.getByText("More"));
  screen.getByText("More").closest("details")!.open = true;
  fireEvent.keyDown(document, { key: "Tab" });
  expect(document.activeElement).toBe(screen.getByText("More"));
});
