import { afterEach, expect, it, vi } from "vitest";
import { cleanup, fireEvent, render, screen } from "@testing-library/react";
import { CopyButton } from "./CopyButton";

afterEach(cleanup);

it("does not claim to have copied when the clipboard refuses", async () => {
  const write = vi.fn(async () => Promise.reject(new Error("denied")));
  vi.stubGlobal("navigator", { clipboard: { writeText: write } });
  render(<CopyButton text="x" />);
  fireEvent.click(screen.getByRole("button", { name: "Copy" }));
  await vi.waitFor(() => expect(write).toHaveBeenCalled());
  expect(screen.getByRole("button", { name: "Copy" })).toBeTruthy();
  vi.unstubAllGlobals();
});
