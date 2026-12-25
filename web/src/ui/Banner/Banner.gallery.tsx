import { Banner, Button, Stack } from "..";

export default function Gallery() {
  return (
    <Stack gap="2">
      {(["info", "success", "warning", "error"] as const).map((tone) => (
        <Banner key={tone} tone={tone} action={<Button size="sm">Next step</Button>}>
          {`A message in the ${tone} tone.`}
        </Banner>
      ))}
    </Stack>
  );
}
