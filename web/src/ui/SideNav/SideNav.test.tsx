import { afterEach, expect, it } from "vitest";
import { cleanup, render, screen, within } from "@testing-library/react";
import { SideNav } from "./SideNav";

afterEach(cleanup);

it("groups the sections and marks the current page", () => {
  render(
    <SideNav
      groups={[
        { title: "Overview", links: [{ href: "#/home", label: "Home", icon: "house", current: true }] },
        { title: "Risk", links: [{ href: "#/findings", label: "Findings", icon: "shield-alert", current: false }] },
      ]}
    />,
  );
  expect(screen.getByRole("navigation", { name: "Sections" })).toBeTruthy();
  expect(
    within(screen.getByRole("list", { name: "Risk" }))
      .getByRole("link")
      .getAttribute("aria-current"),
  ).toBeNull();
  expect(screen.getByRole("link", { name: "Home" }).getAttribute("aria-current")).toBe("page");
});
