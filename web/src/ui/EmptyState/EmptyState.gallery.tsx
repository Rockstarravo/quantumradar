import { ButtonLink, EmptyState } from "..";

export default function Gallery() {
  return (
    <>
      <EmptyState
        icon="server"
        title="No hosts yet"
        action={
          <ButtonLink variant="primary" href="#add">
            Add a host
          </ButtonLink>
        }
      >
        Add the first one to start.
      </EmptyState>
    </>
  );
}
