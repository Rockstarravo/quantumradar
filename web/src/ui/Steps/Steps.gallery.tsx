import { ButtonLink, Checklist, Stack, Steps } from "..";

const install = () => (
  <ButtonLink variant="primary" href="#install">
    Install a collector
  </ButtonLink>
);

export default function Gallery() {
  return (
    <Stack gap="5">
      <Steps label="Example steps" titles={["Name the host", "What to look for", "Review"]} current={1} />
      <Checklist
        label="Example tasks"
        tasks={[
          { key: "host", title: "Add a host", detail: "Name the machine.", done: true },
          { key: "collector", title: "Install a collector", detail: "Run the install command on it.", done: false },
          { key: "scan", title: "Check the first scan", detail: "It starts by itself.", done: false },
        ]}
        action={install}
      />
    </Stack>
  );
}
