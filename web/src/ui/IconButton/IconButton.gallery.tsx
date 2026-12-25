import { IconButton, Inline } from "..";

export default function Gallery() {
  return (
    <>
      <Inline>
        <IconButton icon="x" label="Close" />
        <IconButton icon="copy" label="Copy" size="sm" />
        <IconButton icon="search" label="Search" disabled />
      </Inline>
    </>
  );
}
