import { afterEach, expect, it } from "vitest";
import { cleanup, render, screen } from "@testing-library/react";
import { Progress } from "./Progress";

afterEach(cleanup);

it("is named by its words, with or without a known end", () => {
  render(
    <>
      <Progress text="Read 5 of 8" value={5} max={8} />
      <Progress text="Receiving" />
    </>,
  );
  const known = screen.getByRole<HTMLProgressElement>("progressbar", { name: "Read 5 of 8" });
  expect([known.value, known.max]).toEqual([5, 8]);
  expect(screen.getByRole("progressbar", { name: "Receiving" }).hasAttribute("value")).toBe(false);
});
