import { useState } from "react";
import { Button, Drawer } from "..";

export default function Gallery() {
  const [open, setOpen] = useState(false);
  return (
    <>
      <Button onClick={() => setOpen(true)}>Open the drawer</Button>
      {open && (
        <Drawer title="Certificate on web-1" onClose={() => setOpen(false)}>
          <p>Escape, the close button or a press outside closes it.</p>
        </Drawer>
      )}
    </>
  );
}
