import { afterEach, expect, it, vi } from "vitest";
import { cleanup, fireEvent, render, screen } from "@testing-library/react";
import { CopyField, middle } from "./CopyField";

afterEach(cleanup);

it("shortens the middle of a long value and copies the whole of it", async () => {
  const write = vi.fn(async () => undefined);
  vi.stubGlobal("navigator", { clipboard: { writeText: write } });
  const id = "5d1e2f3a-4b5c-4d6e-8f70-81a2b3c4d5e6";
  render(<CopyField value={id} label="Copy the host ID" />);
  expect(screen.getByTitle(id).textContent).toBe("5d1e2f3a…b3c4d5e6");
  fireEvent.click(screen.getByRole("button", { name: "Copy the host ID" }));
  expect(await screen.findByRole("button", { name: "Copied" })).toBeTruthy();
  expect(write).toHaveBeenCalledWith(id);
  vi.unstubAllGlobals();
  expect(middle("short")).toBe("short");
});
