import { afterEach, expect, it, vi } from "vitest";
import { cleanup, fireEvent, render, screen, within } from "@testing-library/react";
import { Confirm } from "./Confirm";

afterEach(cleanup);

it("asks first, rests on Cancel, and acts only on the second press", () => {
  const act = vi.fn();
  render(<Confirm label="Revoke" question="Revoke it?" action="Yes, revoke" onConfirm={act} />);
  fireEvent.click(screen.getByRole("button", { name: "Revoke" }));
  const ask = screen.getByRole("group", { name: "Revoke it?" });
  const cancel = within(ask).getByRole("button", { name: "Cancel" });
  expect(document.activeElement).toBe(cancel);
  fireEvent.keyDown(cancel, { key: "Escape" });
  expect(document.activeElement).toBe(screen.getByRole("button", { name: "Revoke" }));
  expect(act).not.toHaveBeenCalled();
  fireEvent.click(screen.getByRole("button", { name: "Revoke" }));
  fireEvent.click(screen.getByRole("button", { name: "Yes, revoke" }));
  expect(act).toHaveBeenCalledTimes(1);
});
