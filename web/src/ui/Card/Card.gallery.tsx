import { Card } from "..";

export default function Gallery() {
  return (
    <>
      <Card title="Coverage" action={<a href="#all">See all</a>}>
        7 of 8 hosts scanned.
      </Card>
    </>
  );
}
