# Layout primitives

`Page`, `PageHeader`, `Section`, `Stack`, `Inline`, `Grid` with `Column`, `Toolbar`, `Split`.

- **Use it**: For all space between things. A page never sets a margin, padding or gap itself.
- **Do not use it**: To decorate. A border or a background belongs to a component such as `Card`.
- **Props**: `gap` is a token step, "1" to "8" (4 to 64 px). `Grid` has 12 columns.
- **Accessibility**: `Section` is a region named by its heading. `Toolbar` needs a label.
