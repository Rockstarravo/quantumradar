import { afterEach, expect, it } from "vitest";
import { cleanup, render, screen } from "@testing-library/react";
import { Card } from "./Card";

afterEach(cleanup);

it("is a region named by its title, with an action beside it", () => {
  render(
    <Card title="Coverage" action={<a href="#/coverage">See all</a>}>
      7 of 8 hosts
    </Card>,
  );
  const card = screen.getByRole("region", { name: "Coverage" });
  expect(card.textContent).toContain("7 of 8 hosts");
  expect(screen.getByRole("link", { name: "See all" })).toBeTruthy();
});
