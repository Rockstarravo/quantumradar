import type { FindingFilters } from "../api";

// The list opens with the most severe rating first, then by priority.
export const defaults: FindingFilters = {
  sort: "rating",
  state: "current",
  priority: "",
  rating: "",
  assetId: "",
  algorithm: "",
  concern: "",
  q: "",
};
export const sorts = ["rating", "priority", "asset", "recent", "oldest"] as const;

// filtersFrom reads the filters from the fragment's query, so a link can
// open the list already narrowed. Unknown parameters are ignored; values
// the server refuses come back as an error to retry or clear.
export function filtersFrom(query: string): FindingFilters {
  const p = new URLSearchParams(query);
  const sort = p.get("sort") ?? "";
  return {
    sort: (sorts as readonly string[]).includes(sort) ? (sort as FindingFilters["sort"]) : defaults.sort,
    state: p.has("state") ? (p.get("state") ?? "") : defaults.state,
    priority: p.get("priority") ?? "",
    rating: p.get("rating") ?? "",
    assetId: p.get("assetId") ?? "",
    algorithm: p.get("algorithm") ?? "",
    concern: p.get("concern") ?? "",
    q: (p.get("q") ?? "").slice(0, 100),
  };
}

// queryOf writes the filters that differ from the defaults.
export function queryOf(f: FindingFilters): string {
  const p = new URLSearchParams();
  for (const k of Object.keys(defaults) as (keyof FindingFilters)[]) {
    if (f[k] !== defaults[k]) p.set(k, f[k]);
  }
  return p.toString();
}
