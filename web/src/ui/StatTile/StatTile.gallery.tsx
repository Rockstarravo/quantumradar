import { Column, Grid, StatTile } from "..";

export default function Gallery() {
  return (
    <>
      <Grid>
        <Column span={4}>
          <StatTile label="Hosts" value={1234} />
        </Column>
        <Column span={4}>
          <StatTile label="High" value={21} pressed onSelect={() => undefined} />
        </Column>
        <Column span={4}>
          <StatTile label="Low" value={8} onSelect={() => undefined} />
        </Column>
      </Grid>
    </>
  );
}
