import { afterEach, expect, it } from "vitest";
import { cleanup, render, screen } from "@testing-library/react";
import { iconNames, shapes } from "../icons/icons";
import { Icon } from "./Icon";

afterEach(cleanup);

it("draws a named icon in the text's colour, hidden unless it is labelled", () => {
  const { container } = render(<Icon name="check" />);
  const svg = container.querySelector("svg")!;
  expect(svg.getAttribute("aria-hidden")).toBe("true");
  expect(svg.getAttribute("stroke")).toBe("currentColor");
  expect(svg.querySelector("path")?.getAttribute("d")).toBe("M20 6 9 17l-5-5");
  render(<Icon name="info" size={20} label="More about this" />);
  expect(screen.getByRole("img", { name: "More about this" }).getAttribute("aria-hidden")).toBeNull();
});

it("has something to draw for every icon", () => {
  expect(iconNames.filter((name) => shapes[name].length === 0)).toEqual([]);
});
