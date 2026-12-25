import { EmptyState, Stack, Table, ButtonLink, PriorityBadge, RatingBadge, type TableColumn } from "..";

interface Row {
  name: string;
  priority: string;
  rating: string;
  count: number;
}

const rows: Row[] = [
  { name: "web-1", priority: "high", rating: "disallowed", count: 1204 },
  { name: "db-1", priority: "low", rating: "acceptable", count: 38 },
];

const columns: TableColumn<Row>[] = [
  { key: "name", header: "Host", cell: (r) => r.name, heading: true, sortable: true },
  { key: "priority", header: "Priority", cell: (r) => <PriorityBadge level={r.priority} /> },
  { key: "rating", header: "Rating", cell: (r) => <RatingBadge rating={r.rating} source="NIST" /> },
  { key: "count", header: "Findings", cell: (r) => r.count, numeric: true, sortable: true },
];

export default function Gallery() {
  const empty = (
    <EmptyState title="No hosts yet" action={<ButtonLink href="#add">Add a host</ButtonLink>}>
      Hosts appear here once they are added.
    </EmptyState>
  );
  const base = { columns, rowKey: (r: Row) => r.name, empty };
  const nothing = () => undefined;
  return (
    <Stack gap="6">
      <Table
        {...base}
        caption="Rows that open, with actions"
        rows={rows}
        sort={{ key: "count", direction: "descending" }}
        onSort={nothing}
        onOpen={nothing}
        actions={(r) => ({ label: `More for ${r.name}`, items: [{ label: "Remove", onSelect: nothing }] })}
      />
      <Table {...base} caption="Comfortable" density="comfortable" rows={rows} />
      <Table {...base} caption="Loading" rows={[]} loading />
      <Table {...base} caption="Failed" rows={[]} error="The server did not answer. Try again in a moment." />
      <Table {...base} caption="Empty" rows={[]} />
    </Stack>
  );
}
