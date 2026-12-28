import { Button, ButtonLink, Inline, Stack } from "..";

export default function Gallery() {
  const variants = ["primary", "secondary", "quiet", "danger"] as const;
  return (
    <Stack>
      {(["md", "sm"] as const).map((size) => (
        <Inline key={size}>
          {variants.map((variant) => (
            <Button key={variant} variant={variant} size={size} icon={variant === "primary" ? "plus" : undefined}>
              {variant}
            </Button>
          ))}
          <Button size={size} disabled>
            disabled
          </Button>
          <ButtonLink href="#link" size={size}>
            link
          </ButtonLink>
        </Inline>
      ))}
    </Stack>
  );
}
