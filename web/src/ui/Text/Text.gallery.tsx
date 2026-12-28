import { List, Muted, Quote, Stack, Text } from "..";

export default function Gallery() {
  return (
    <Stack>
      <Text>Three hosts need attention.</Text>
      <Text tone="muted">Counted 5 minutes ago.</Text>
      <Text>
        RSA 1024-bit <Muted>Source code, line 42</Muted>
      </Text>
      <List
        bullets
        items={[
          { key: "a", body: "The key is short." },
          { key: "b", body: "The host faces the internet." },
        ]}
      />
      <Quote words="These servers shall not use TLS 1.0.">
        <Text tone="muted">Guidelines for TLS, Sec. 3.1</Text>
      </Quote>
    </Stack>
  );
}
