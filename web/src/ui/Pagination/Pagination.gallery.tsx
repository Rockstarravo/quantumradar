import { Pagination } from "..";

export default function Gallery() {
  return (
    <>
      <Pagination page={2} onPrevious={() => undefined} />
    </>
  );
}
