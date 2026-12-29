import { afterEach, expect, it, vi } from "vitest";
import { cleanup, fireEvent, render, screen, within } from "@testing-library/react";
import { Table, type Column } from "./Table";

afterEach(cleanup);

interface Host {
  id: string;
  name: string;
  findings: number;
}
const hosts: Host[] = [
  { id: "a", name: "web-1", findings: 12 },
  { id: "b", name: "db-1", findings: 3 },
];
const columns: Column<Host>[] = [
  { key: "name", header: "Host", cell: (h) => h.name, heading: true, sortable: true },
  { key: "findings", header: "Findings", cell: (h) => h.findings, numeric: true, sortable: true },
];
const base = { caption: "Hosts", columns, rowKey: (h: Host) => h.id, empty: "No hosts yet" };

it("names its rows and columns, and opens a row from the button that covers it", () => {
  const open = vi.fn();
  render(<Table {...base} rows={hosts} onOpen={open} />);
  expect(screen.getByRole("table", { name: "Hosts" })).toBeTruthy();
  const row = screen.getByRole("row", { name: /web-1/ });
  expect(within(row).getByRole("rowheader").textContent).toBe("web-1");
  expect(within(row).getByRole("cell").className).toMatch(/numeric/);
  fireEvent.click(within(row).getByRole("button", { name: "web-1" }));
  expect(open).toHaveBeenCalledWith(hosts[0]);
});

it("asks for the other direction when a sorted column is pressed again", () => {
  const sort = vi.fn();
  const { rerender } = render(<Table {...base} rows={hosts} sort={{ key: "name", direction: "ascending" }} onSort={sort} />);
  expect(screen.getByRole("columnheader", { name: "Host" }).getAttribute("aria-sort")).toBe("ascending");
  fireEvent.click(screen.getByRole("button", { name: "Host" }));
  fireEvent.click(screen.getByRole("button", { name: "Findings" }));
  expect(sort.mock.calls).toEqual([[{ key: "name", direction: "descending" }], [{ key: "findings", direction: "ascending" }]]);
  rerender(<Table {...base} rows={hosts} sort={{ key: "name", direction: "descending" }} onSort={sort} />);
  expect(screen.getByRole("columnheader", { name: "Host" }).querySelector("[data-icon]")?.getAttribute("data-icon")).toBe("chevron-down");
});

it("keeps a row's actions in one menu at its end", () => {
  const remove = vi.fn();
  render(
    <Table
      {...base}
      hideCaption
      density="comfortable"
      rows={hosts}
      actions={(h) => ({ label: `More for ${h.name}`, items: [{ label: "Remove", onSelect: () => remove(h.id) }] })}
    />,
  );
  expect(screen.getByRole("table", { name: "Hosts" }).querySelector("caption")).toBeNull();
  expect(screen.getByRole("columnheader", { name: "Actions" })).toBeTruthy();
  fireEvent.click(screen.getByRole("button", { name: "More for db-1" }));
  fireEvent.click(screen.getByRole("button", { name: "Remove" }));
  expect(remove).toHaveBeenCalledWith("b");
});

it("says so when it is loading, has failed or is empty", () => {
  const { rerender } = render(<Table {...base} rows={[]} loading />);
  expect(screen.getByRole("status").textContent).toContain("Loading");
  rerender(<Table {...base} rows={hosts} error="The server did not answer." />);
  expect(screen.getByRole("alert").textContent).toBe("The server did not answer.");
  expect(screen.queryByText("web-1")).toBeNull();
  rerender(<Table {...base} rows={[]} />);
  expect(screen.getByText("No hosts yet")).toBeTruthy();
});

it("opens a row from anywhere on it, but not from a control of its own", () => {
  const open = vi.fn();
  render(
    <Table
      {...base}
      rows={hosts}
      onOpen={open}
      actions={(h) => ({ label: `More for ${h.name}`, items: h.id === "a" ? [{ label: "Remove", onSelect: () => {} }] : [] })}
    />,
  );
  const row = screen.getByRole("row", { name: /web-1/ });
  fireEvent.click(within(row).getAllByRole("cell")[0]!);
  expect(open).toHaveBeenCalledTimes(1);
  fireEvent.click(within(row).getByRole("button", { name: "More for web-1" }));
  fireEvent.click(within(row).getByRole("button", { name: "Remove" }));
  expect(open).toHaveBeenCalledTimes(1);
  // A row with nothing to offer has no menu.
  expect(screen.queryByRole("button", { name: "More for db-1" })).toBeNull();
});
