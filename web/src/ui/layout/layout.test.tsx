import { createRef } from "react";
import { afterEach, expect, it } from "vitest";
import { cleanup, render, screen } from "@testing-library/react";
import { Centered, Column, Grid, Inline, Page, PageHeader, Section, Split, Stack, Tiles, Toolbar } from "./layout";

afterEach(cleanup);

it("lays out a page with a title, a line about it, an action and named sections", () => {
  render(
    <Page>
      <PageHeader title="Fleet" id="t" description="Every host." action={<b>Add</b>} />
      <Section title="Hosts">list</Section>
      <Toolbar label="Actions">tools</Toolbar>
    </Page>,
  );
  expect(screen.getByRole("heading", { level: 1, name: "Fleet" }).id).toBe("t");
  expect(screen.getByText("Every host.")).toBeTruthy();
  expect(screen.getByRole("region", { name: "Hosts" }).textContent).toContain("list");
  expect(screen.getByRole("group", { name: "Actions" }).textContent).toBe("tools");
});

it("takes its gaps and spans from closed sets of classes", () => {
  const { container } = render(
    <Stack gap="6">
      <Inline>a</Inline>
      <Inline align="end" wrap={false} between>
        b
      </Inline>
      <Grid>
        <Column span={4}>c</Column>
      </Grid>
      <Split detail="e">d</Split>
      <PageHeader title="Plain" />
    </Stack>,
  );
  const names = [...container.querySelectorAll("div")].map((d) => d.className).join(" ");
  for (const part of ["stack", "gap6", "gap2", "wrap", "end", "between", "grid", "gap4", "span4", "split"])
    expect(names).toMatch(new RegExp(`_${part}_`));
  expect(container.querySelector("[style]")).toBeNull();
});

it("nests sections by heading level, and lets a flow move focus to one", () => {
  const heading = createRef<HTMLHeadingElement>();
  render(
    <Section title="Outer" level={3}>
      <Section title="Inner" level={4} headingRef={heading}>
        text
      </Section>
    </Section>,
  );
  expect(screen.getByRole("heading", { level: 3, name: "Outer" }).hasAttribute("tabindex")).toBe(false);
  heading.current?.focus();
  expect(document.activeElement).toBe(screen.getByRole("heading", { level: 4, name: "Inner" }));
});

it("centres a lone panel and names a row of tiles", () => {
  const { container } = render(
    <Centered>
      <Tiles label="Counts">tiles</Tiles>
    </Centered>,
  );
  expect(container.firstElementChild?.className).toMatch(/_centered_/);
  expect(screen.getByLabelText("Counts").textContent).toBe("tiles");
});
