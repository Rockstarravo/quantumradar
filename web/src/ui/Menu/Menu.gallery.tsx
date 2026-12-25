import { Icon, Menu } from "..";

export default function Gallery() {
  return (
    <>
      <Menu
        label="More for web-1"
        trigger={<Icon name="ellipsis" />}
        items={[
          { label: "Open", icon: "chevron-right", href: "#open" },
          { label: "Remove", icon: "x", onSelect: () => undefined },
        ]}
      />
    </>
  );
}
