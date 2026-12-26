import { afterEach, expect, it } from "vitest";
import { cleanup, fireEvent, render, screen } from "@testing-library/react";
import { AppShell } from "./AppShell";

afterEach(cleanup);

it("frames the page, and lets the keyboard skip the menu", () => {
  render(
    <AppShell groups={[]} user="Olga">
      The page
    </AppShell>,
  );
  expect(screen.getByRole("banner").textContent).toBe("Olga");
  const main = screen.getByRole("main");
  expect(main.textContent).toBe("The page");
  fireEvent.click(screen.getByRole("button", { name: "Skip to the page" }));
  expect(document.activeElement).toBe(main);
});
