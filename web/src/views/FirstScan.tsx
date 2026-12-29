import { useCallback } from "react";
import { api, type ReadOptions } from "../api";
import { enrollText as text, sharedText } from "../labels";
import { Status } from "../Status";
import { useLoad } from "../useLoad";
import { usePoll } from "../usePoll";
import { Inline, Section, Stack, Text } from "../ui";
import { Chips, refreshMs, scanGuidance, ScanProgress } from "./ScanView";
import { HostTopFindings } from "./shared";

// FirstScan follows a new host's first scan and, once its results are
// processed, shows what it found, so adding a host ends at its findings.
export function FirstScan({ assetId }: { assetId: string }) {
  const fetcher = useCallback((o: ReadOptions) => api.scans({ assetId, state: "" }, undefined, o, 1), [assetId]);
  const [load, retry, refresh] = useLoad(fetcher, `first-scan:${assetId}`);
  const scan = load.state === "ok" ? load.value.items[0] : undefined;
  const live = load.state === "ok" && (!scan || scan.state === "open" || scan.projection === "pending");
  usePoll(refresh, refreshMs, live);
  return (
    <Section title={text.firstScan} level={4}>
      <Status load={load} retry={retry} />
      {load.state === "ok" && (
        <Stack>
          {scan && (
            <Inline gap="4">
              <Chips scan={scan} />
              <ScanProgress scan={scan} />
            </Inline>
          )}
          <Text live>{scanGuidance(scan)}</Text>
          {live && <Text tone="muted">{sharedText.updates(refreshMs / 1000)}</Text>}
          {scan?.projection === "projected" && <HostTopFindings assetId={assetId} />}
          <Inline gap="4">
            {scan && <a href={`#/scan/${encodeURIComponent(scan.id)}`}>{text.openScan}</a>}
            {scan?.projection === "projected" && <a href={`#/findings?assetId=${encodeURIComponent(assetId)}`}>{text.allFindings}</a>}
          </Inline>
        </Stack>
      )}
    </Section>
  );
}
