import { CheckField, Field, FieldGroup, SelectField, Stack } from "..";

const nothing = () => undefined;
const often = [
  { value: "1", label: "Every hour" },
  { value: "24", label: "Every day" },
];

export default function Gallery() {
  return (
    <Stack>
      <Field label="Host name" value="web-1" onChange={nothing} hint="The machine's own name." />
      <Field label="Display name" value="Web	server" onChange={nothing} invalid hint="It holds a character a name may not have." />
      <Field label="Group" value="default" onChange={nothing} disabled />
      <SelectField label="Scan frequency" value="24" options={often} onChange={nothing} hint="The first scan is due at once." />
      <FieldGroup legend="Look for">
        <CheckField label="Certificates" description="X.509 certificates in PEM or DER files." checked onChange={nothing} />
        <CheckField label="Installed packages" checked={false} onChange={nothing} />
      </FieldGroup>
    </Stack>
  );
}
