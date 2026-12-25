import { afterEach, expect, it } from "vitest";
import { cleanup, render, screen } from "@testing-library/react";
import { EmptyState } from "./EmptyState";

afterEach(cleanup);

it("says what is missing and offers the next step", () => {
  render(
    <EmptyState title="No hosts yet" icon="server" action={<a href="#/fleet/add">Add a host</a>}>
      Add the first one to start.
    </EmptyState>,
  );
  expect(screen.getByText("No hosts yet")).toBeTruthy();
  expect(screen.getByText("Add the first one to start.")).toBeTruthy();
  expect(screen.getByRole("link", { name: "Add a host" })).toBeTruthy();
});
