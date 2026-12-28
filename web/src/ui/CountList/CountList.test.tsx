import { afterEach, expect, it } from "vitest";
import { cleanup, render, screen } from "@testing-library/react";
import { CountList } from "./CountList";

afterEach(cleanup);

it("puts a count beside each badge, linked where there is somewhere to go", () => {
  render(
    <>
      <CountList
        label="By priority"
        items={[
          { key: "high", count: 1200, badge: "High", href: "#/findings?priority=high" },
          { key: "low", count: 0, badge: "Low" },
        ]}
      />
      <CountList label="On web-1" inline items={[{ key: "high", count: 2, badge: "High" }]} />
    </>,
  );
  expect([...screen.getByRole("list", { name: "By priority" }).children].map((li) => li.textContent)).toEqual(["1,200 High", "0 Low"]);
  expect(screen.getAllByRole("link").map((l) => l.getAttribute("href"))).toEqual(["#/findings?priority=high"]);
  expect(screen.getByRole("list", { name: "On web-1" }).className).toMatch(/inline/);
});
