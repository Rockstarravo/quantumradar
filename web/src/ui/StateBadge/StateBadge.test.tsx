import { afterEach, expect, it } from "vitest";
import { cleanup, render, screen } from "@testing-library/react";
import { StateBadge, type State } from "./StateBadge";

afterEach(cleanup);

it("shows a word and an icon of its own for each state", () => {
  const states: State[] = ["ok", "warn", "bad", "running", "muted"];
  render(states.map((s) => <StateBadge key={s} state={s}>{`is ${s}`}</StateBadge>));
  const icons = states.map((s) => screen.getByText(`is ${s}`).querySelector("[data-icon]")?.getAttribute("data-icon"));
  expect(new Set(icons).size).toBe(states.length);
});
