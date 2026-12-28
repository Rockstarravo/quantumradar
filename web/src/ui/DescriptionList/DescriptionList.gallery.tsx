import { DescriptionList } from "..";

export default function Gallery() {
  return (
    <DescriptionList
      facts={[
        { label: "Host", value: "web-1" },
        { label: "Key size", value: "1024 bits" },
        { label: "Found by", value: "Certificates" },
      ]}
    />
  );
}
