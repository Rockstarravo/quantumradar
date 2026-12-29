import { api, type HealthStatus, type SystemHealth } from "../api";
import { healthText as text, routeText, rulesText } from "../labels";
import { Ago, Status } from "../Status";
import { useLoad } from "../useLoad";
import {
  Banner,
  Button,
  Command,
  Muted,
  PageHeader,
  Section,
  Skeleton,
  Stack,
  StateBadge,
  Table,
  Text,
  type BannerTone,
  type State,
  type TableColumn,
} from "../ui";
import { RulesInUse } from "./shared";

const states: Record<HealthStatus, State> = { ok: "ok", warn: "warn", fail: "bad" };
const tones: Record<HealthStatus, BannerTone> = { ok: "success", warn: "warning", fail: "error" };

// A link from the server is used only when it is a console route with a
// simple query, so a check can never point the page anywhere else.
const routePattern = /^[a-z]+(\?[A-Za-z0-9_=,&-]*)?$/;

export function checkLink(link: string | undefined): { href: string; text: string } | null {
  if (!link || !routePattern.test(link)) return null;
  const page = link.split("?")[0] ?? "";
  return { href: `#/${link}`, text: text.open(`${page.charAt(0).toUpperCase()}${page.slice(1)}`) };
}

const columns: TableColumn<SystemHealth["checks"][number]>[] = [
  { key: "area", header: text.area, heading: true, cell: (c) => `${c.area.charAt(0).toUpperCase()}${c.area.slice(1)}` },
  {
    key: "status",
    header: text.state,
    cell: (c) => <StateBadge state={states[c.status] ?? "muted"}>{text.status[c.status] ?? c.status}</StateBadge>,
  },
  {
    key: "says",
    header: text.says,
    cell: (c) => {
      const link = checkLink(c.link);
      return (
        <>
          {c.message}
          {link && " "}
          {link && <a href={link.href}>{link.text}</a>}
        </>
      );
    },
  },
];

// HealthView shows the server's own checks, the ones `quantumradar doctor`
// prints: its certificates, the database, the worker and the collectors.
export function HealthView() {
  const [load, retry] = useLoad(api.health, "health");
  const [summary] = useLoad(api.findingSummary, "health-rules");
  return (
    <Stack>
      <PageHeader title={routeText.pages.health} description={text.about} />
      <Status load={load} retry={retry} />
      {load.state === "ok" && (
        <>
          <Banner tone={tones[load.value.status] ?? "info"} action={<Button onClick={retry}>{text.again}</Button>}>
            <strong>{`${text.status[load.value.status] ?? load.value.status}.`}</strong> {text.summary[load.value.status]}{" "}
            <Muted>
              {text.checked} <Ago value={load.value.asOf} />
              {"."}
            </Muted>
          </Banner>
          <Table
            caption={text.caption}
            hideCaption
            columns={columns}
            rows={load.value.checks}
            rowKey={(c) => `${c.area}: ${c.message}`}
            empty={<Text tone="muted">{text.none}</Text>}
          />
          <Section title={rulesText.title}>
            {summary.state === "loading" ? <Skeleton /> : <RulesInUse summary={summary.state === "ok" ? summary.value : null} />}
          </Section>
          <Text tone="muted">{text.doctor}</Text>
          <Command text={text.doctorCommand} label={text.copyDoctor} />
        </>
      )}
    </Stack>
  );
}
