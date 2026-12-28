import { FilterBar } from "..";

export default function Gallery() {
  const nothing = () => undefined;
  return (
    <FilterBar
      label="Example filters"
      search={{ label: "Search", value: "", placeholder: "Host, algorithm…", onChange: nothing }}
      selects={[{ label: "Priority", value: "high", options: [{ value: "high", label: "High" }], onChange: nothing }]}
      active={[{ label: "Priority", value: "High", onRemove: nothing }]}
      onClear={nothing}
    />
  );
}
