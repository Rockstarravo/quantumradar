# Steps

`Steps` shows where a flow is; `Checklist` is things to do in order, each checked off by its own evidence.

- **Use it**: `Steps` at the top of a wizard, `Checklist` for setting up.
- **Do not use it**: For pages of a list (`Pagination`) or views of one thing (`Tabs`).
- **Props**: `current` counts from 0. `action` returns what to press for the next task.
- **Accessibility**: Ordered lists; the current step has `aria-current`, and each task says in words whether it is done.
