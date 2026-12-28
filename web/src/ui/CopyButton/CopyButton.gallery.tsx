import { CopyButton, Inline } from "..";

export default function Gallery() {
  return (
    <>
      <Inline>
        <CopyButton text="text" />
        <CopyButton text="text" small label="Copy command" />
        <CopyButton text="" disabled />
      </Inline>
    </>
  );
}
