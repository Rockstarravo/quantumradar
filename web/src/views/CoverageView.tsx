import { api, type Coverage } from "../api";
import { coverageRows, coverageText as text, routeText } from "../labels";
import { Ago, Status } from "../Status";
import { useLoad } from "../useLoad";
import { Banner, Muted, PageHeader, Stack, StateBadge, Table, Text, type TableColumn } from "../ui";
import { NextStep } from "./shared";

function percent(part: number, whole: number): string {
  return `${Math.round((part / whole) * 1000) / 10}%`;
}

export function CoverageView() {
  const [load, retry] = useLoad(api.coverage, "coverage");
  return (
    <Stack>
      <PageHeader title={routeText.pages.coverage} description={text.about} />
      <Status load={load} retry={retry} />
      {load.state === "ok" &&
        (load.value.expected === 0 ? (
          <NextStep title={text.none} action={text.getStarted} href="#/home">
            {text.noneHelp}
          </NextStep>
        ) : (
          <Covered coverage={load.value} />
        ))}
    </Stack>
  );
}

interface CoverageRow {
  row: (typeof coverageRows)[number];
  n: number;
  of: number;
}

const columns: TableColumn<CoverageRow>[] = [
  { key: "result", header: text.result, heading: true, cell: ({ row }) => <StateBadge state={row.tone}>{row.label}</StateBadge> },
  { key: "count", header: text.count, numeric: true, cell: (r) => r.n },
  { key: "share", header: text.share, numeric: true, cell: (r) => percent(r.n, r.of) },
  { key: "meaning", header: text.meaning, cell: ({ row }) => <Muted>{row.help}</Muted> },
];

// Covered counts each scope once, by the most recent terminal scan of its
// current revision; percentages use the expected scopes as denominator.
function Covered({ coverage: c }: { coverage: Coverage }) {
  return (
    <>
      {c.projectionFailed > 0 && (
        <Banner tone="error" action={<a href="#/scan">{text.openScans}</a>}>
          {text.notUpdated(c.projectionFailed)} {text.notUpdatedHelp}
        </Banner>
      )}
      <Text>
        {text.registered(c.registered, c.expected)} {text.counted} <Ago value={c.asOf} />
        {"."}
      </Text>
      <Table
        caption={text.caption}
        columns={columns}
        rows={coverageRows.map((row) => ({ row, n: c[row.key], of: c.expected }))}
        rowKey={(r) => r.row.key}
        empty={null}
      />
    </>
  );
}
