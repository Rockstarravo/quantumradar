import { Centered, Column, Grid, Inline, PageHeader, Section, StatTile, Stack, Toolbar, Button, Split, Card, Tiles } from "..";

export default function Gallery() {
  return (
    <>
      <Stack gap="5">
        <PageHeader title="Page title" description="One line about the page." action={<Button variant="primary">Main action</Button>} />
        <Toolbar label="Example toolbar">
          <Button>One</Button>
          <Button>Two</Button>
        </Toolbar>
        <Section title="A section, with a grid">
          <Grid>
            <Column span={4}>
              <StatTile label="Span 4" value={4} />
            </Column>
            <Column span={8}>
              <StatTile label="Span 8" value={8} />
            </Column>
          </Grid>
        </Section>
        <Section title="A section inside another" level={3}>
          <Tiles label="Example tiles">
            <StatTile label="One" value={1} />
            <StatTile label="Two" value={2} />
          </Tiles>
        </Section>
        <Centered>
          <Card title="Centred">A lone panel, such as sign-in.</Card>
        </Centered>
        <Inline between>
          <span>Left</span>
          <span>Right</span>
        </Inline>
        <Split detail={<Card title="Detail">Beside the list, or under it.</Card>}>
          <Card title="List">The list.</Card>
        </Split>
      </Stack>
    </>
  );
}
