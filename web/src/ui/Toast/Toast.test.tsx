import { afterEach, expect, it } from "vitest";
import { cleanup, fireEvent, render, screen } from "@testing-library/react";
import { ToastProvider, useToast } from "./Toast";

afterEach(cleanup);

function Say() {
  const toast = useToast();
  return (
    <button type="button" onClick={() => toast("Saved.")}>
      Save
    </button>
  );
}

it("says a confirmation in a live region, and does nothing without a provider", () => {
  const { unmount } = render(<Say />);
  fireEvent.click(screen.getByRole("button", { name: "Save" }));
  expect(screen.queryByText("Saved.")).toBeNull();
  unmount();
  render(
    <ToastProvider>
      <Say />
    </ToastProvider>,
  );
  fireEvent.click(screen.getByRole("button", { name: "Save" }));
  expect(screen.getByRole("status").textContent).toBe("Saved.");
});
