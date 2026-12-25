import { Button, useToast } from "..";

export default function Gallery() {
  const toast = useToast();
  return <Button onClick={() => toast("Saved.")}>Show a toast</Button>;
}
