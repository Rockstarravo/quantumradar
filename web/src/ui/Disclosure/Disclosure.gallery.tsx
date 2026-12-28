import { CopyField, DescriptionList, Disclosure } from "..";

export default function Gallery() {
  return (
    <Disclosure title="Technical details">
      <DescriptionList facts={[{ label: "Scan ID", value: <CopyField value="33333333-3333-4333-8333-333333333333" label="Copy the scan ID" /> }]} />
    </Disclosure>
  );
}
