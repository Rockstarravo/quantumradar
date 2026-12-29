import { Progress, Stack } from "..";

export default function Gallery() {
  return (
    <Stack>
      <Progress text="Read 5 of 8" value={5} max={8} />
      <Progress text="140 items received so far" />
    </Stack>
  );
}
