import { SideNav } from "..";

export default function Gallery() {
  return (
    <>
      <SideNav
        groups={[
          {
            title: "Overview",
            links: [
              { href: "#home", label: "Home", icon: "house", current: true },
              { href: "#coverage", label: "Coverage", icon: "gauge", current: false },
            ],
          },
        ]}
      />
    </>
  );
}
