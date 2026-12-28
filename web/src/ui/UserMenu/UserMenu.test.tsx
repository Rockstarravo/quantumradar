import { afterEach, expect, it, vi } from "vitest";
import { cleanup, fireEvent, render, screen } from "@testing-library/react";
import { UserMenu } from "./UserMenu";

afterEach(cleanup);

it("shows who is signed in, the licences and the way out", () => {
  const out = vi.fn();
  render(<UserMenu person="Olga Operator" roleName="Operator" licencesHref="#/licences" onSignOut={out} />);
  fireEvent.click(screen.getByRole("button", { name: "Olga Operator Operator" }));
  expect(screen.getByRole("link", { name: "Licences" }).getAttribute("href")).toBe("#/licences");
  fireEvent.click(screen.getByRole("button", { name: "Sign out" }));
  expect(out).toHaveBeenCalledTimes(1);
});
