import { afterEach, expect, it, vi } from "vitest";
import { cleanup, fireEvent, render, screen } from "@testing-library/react";
import { StatTile } from "./StatTile";

afterEach(cleanup);

it("is a count, and a filter only when it can be selected", () => {
  const select = vi.fn();
  render(
    <>
      <StatTile label="Hosts" value={1234} help="Registered hosts" />
      <StatTile label="High" value={3} pressed onSelect={select} />
      <StatTile label="Low" value={0} onSelect={select} />
    </>,
  );
  expect(screen.getByTitle("Registered hosts").textContent).toBe(`${(1234).toLocaleString()}Hosts`);
  const tiles = screen.getAllByRole("button");
  expect(tiles.map((b) => b.getAttribute("aria-pressed"))).toEqual(["true", "false"]);
  fireEvent.click(tiles[0]!);
  expect(select).toHaveBeenCalledTimes(1);
});
