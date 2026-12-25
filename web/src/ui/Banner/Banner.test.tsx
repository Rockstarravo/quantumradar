import { afterEach, expect, it } from "vitest";
import { cleanup, render, screen } from "@testing-library/react";
import { Banner } from "./Banner";

afterEach(cleanup);

it("announces an error at once and anything else politely", () => {
  render(
    <>
      <Banner tone="error" action={<button type="button">Try again</button>}>
        The server did not answer.
      </Banner>
      <Banner>Findings are updating.</Banner>
    </>,
  );
  expect(screen.getByRole("alert").textContent).toContain("The server did not answer.");
  expect(screen.getByRole("status").textContent).toBe("Findings are updating.");
});
