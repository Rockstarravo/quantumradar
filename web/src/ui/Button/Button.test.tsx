import { afterEach, expect, it, vi } from "vitest";
import { cleanup, fireEvent, render, screen } from "@testing-library/react";
import { Button, ButtonLink } from "./Button";

afterEach(cleanup);

it("is a plain button in every variant and size, and never submits by accident", () => {
  const press = vi.fn();
  render(
    <>
      <Button onClick={press}>Save</Button>
      <Button variant="primary" size="sm" icon="plus">
        Add
      </Button>
      <Button variant="danger" disabled onClick={press}>
        Delete
      </Button>
      <Button type="submit">Send</Button>
    </>,
  );
  const save = screen.getByRole("button", { name: "Save" });
  fireEvent.click(save);
  fireEvent.click(screen.getByRole("button", { name: "Delete" }));
  expect(press).toHaveBeenCalledTimes(1);
  expect(save.getAttribute("type")).toBe("button");
  expect(screen.getByRole("button", { name: "Send" }).getAttribute("type")).toBe("submit");
  const add = screen.getByRole("button", { name: "Add" });
  expect(add.className).toMatch(/primary.*sm/);
  expect(add.querySelector("[data-icon=plus]")).toBeTruthy();
});

it("gives its element to a ref, and links look the same", () => {
  const ref = { current: null as HTMLButtonElement | null };
  render(
    <>
      <Button ref={ref}>Focus me</Button>
      <ButtonLink href="#/fleet" icon="server" variant="quiet" size="sm">
        Fleet
      </ButtonLink>
      <ButtonLink href="#/home">Home</ButtonLink>
    </>,
  );
  expect(ref.current?.textContent).toBe("Focus me");
  expect(screen.getByRole("link", { name: "Fleet" }).getAttribute("href")).toBe("#/fleet");
  expect(screen.getByRole("link", { name: "Home" }).className).toMatch(/button/);
});
