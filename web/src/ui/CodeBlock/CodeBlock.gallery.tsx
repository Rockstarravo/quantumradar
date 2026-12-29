import { CodeBlock, Command, Stack } from "..";

export default function Gallery() {
  return (
    <Stack>
      <CodeBlock title="policy.json on the host" label="Example policy" text={'{\n  "selectors": { "etc": { "root": "/etc", "exclude": [] } }\n}'} />
      <Command text="systemctl status quantumradar-collector" label="Copy the status command" />
    </Stack>
  );
}
