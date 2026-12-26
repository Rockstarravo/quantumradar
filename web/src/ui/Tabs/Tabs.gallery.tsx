import { useState } from "react";
import { Tabs } from "..";

export default function Gallery() {
  const [tab, setTab] = useState("one");
  return (
    <Tabs
      label="Example tabs"
      current={tab}
      onChange={setTab}
      tabs={[
        { key: "one", label: "Evidence", content: "What the scan saw." },
        { key: "two", label: "Sources", content: "What each standard says." },
        { key: "three", label: "Disabled", content: "", disabled: true },
      ]}
    />
  );
}
