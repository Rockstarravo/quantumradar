import { licencesText, ui } from "../labels";
import { Status } from "../Status";
import { PageHeader, Stack } from "../ui";
import { useLoad } from "../useLoad";
import styles from "./LicencesView.module.css";

// The notices are large, so they load only when someone opens this page.
const loadNotices = async () => (await import("../../../THIRD_PARTY_NOTICES.txt?raw")).default;

export function LicencesView() {
  const [load, retry] = useLoad(loadNotices, "licences");
  return (
    <Stack gap="5">
      <PageHeader title={ui.licences} description={licencesText.about} />
      <Status load={load} retry={retry} />
      {load.state === "ok" && (
        <pre className={styles.notices} role="region" aria-label={licencesText.text} tabIndex={0}>
          {load.value}
        </pre>
      )}
    </Stack>
  );
}
