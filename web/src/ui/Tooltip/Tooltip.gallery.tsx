import { Button, Tooltip } from "..";

export default function Gallery() {
  return (
    <>
      <Tooltip text="Hover or focus shows this; Escape hides it.">{(props) => <Button {...props}>Explained</Button>}</Tooltip>
    </>
  );
}
