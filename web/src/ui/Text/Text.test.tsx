import { afterEach, expect, it } from "vitest";
import { cleanup, render, screen } from "@testing-library/react";
import { List, Muted, Quote, Text } from "./Text";

afterEach(cleanup);

it("is plain, quiet or read out when it changes", () => {
  render(
    <>
      <Text>One</Text>
      <Text tone="muted" live>
        Two <Muted help="more">three</Muted>
      </Text>
    </>,
  );
  expect(screen.getByText("One").className).not.toMatch(/muted/);
  expect(screen.getByRole("status").className).toMatch(/muted/);
  expect(screen.getByTitle("more").textContent).toBe("three");
});

it("lists things, with or without bullets", () => {
  render(
    <>
      <List label="Hosts" items={[{ key: "a", body: "web-1" }]} />
      <List label="Reasons" bullets items={[{ key: "b", body: "Old" }]} />
    </>,
  );
  expect(screen.getByRole("list", { name: "Hosts" }).className).not.toMatch(/bullets/);
  expect(screen.getByRole("list", { name: "Reasons" }).className).toMatch(/bullets/);
});

it("keeps a source's words apart from the page's own", () => {
  render(<Quote words="shall not use">Sec. 3.1</Quote>);
  expect(screen.getByText("shall not use").tagName).toBe("BLOCKQUOTE");
  expect(screen.getByText("Sec. 3.1").tagName).not.toBe("BLOCKQUOTE");
});
