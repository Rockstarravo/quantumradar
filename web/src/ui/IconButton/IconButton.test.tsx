import { afterEach, expect, it, vi } from "vitest";
import { cleanup, fireEvent, render, screen } from "@testing-library/react";
import { IconButton } from "./IconButton";

afterEach(cleanup);

it("is named by its label, in both sizes, and can be disabled", () => {
  const press = vi.fn();
  render(
    <>
      <IconButton icon="x" label="Close" onClick={press} />
      <IconButton icon="copy" label="Copy" size="sm" disabled onClick={press} />
    </>,
  );
  fireEvent.click(screen.getByRole("button", { name: "Close" }));
  fireEvent.click(screen.getByRole("button", { name: "Copy" }));
  expect(press).toHaveBeenCalledTimes(1);
});
