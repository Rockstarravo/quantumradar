import { afterEach, expect, it, vi } from "vitest";
import { act, cleanup, fireEvent, render, screen } from "@testing-library/react";
import { CodeBlock, Command } from "./CodeBlock";

afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
});

it("copies the whole text, and a keyboard can scroll it", async () => {
  const writeText = vi.fn(async () => undefined);
  vi.stubGlobal("navigator", { clipboard: { writeText } });
  render(
    <>
      <CodeBlock title="Run on the host" label="Install command" text={"a\nb"} copyLabel="Copy command" />
      <Command text="systemctl status" label="Copy the status command" />
    </>,
  );
  const block = screen.getByRole("region", { name: "Install command" });
  expect([block.tabIndex, block.textContent]).toEqual([0, "a\nb"]);
  await act(async () => fireEvent.click(screen.getByRole("button", { name: "Copy command" })));
  await act(async () => fireEvent.click(screen.getByRole("button", { name: "Copy the status command" })));
  expect(writeText.mock.calls).toEqual([["a\nb"], ["systemctl status"]]);
});
