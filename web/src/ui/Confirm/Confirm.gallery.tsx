import { Confirm } from "..";

export default function Gallery() {
  return (
    <>
      <Confirm label="Revoke" question="Revoke this enrollment?" action="Revoke it" onConfirm={() => undefined} />
    </>
  );
}
