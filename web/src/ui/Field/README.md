# Field

The form controls: `Field` (text and times), `SelectField`, `CheckField`, and `FieldGroup` for controls that answer one question.

- **Use it**: For everything a person fills in. Put a form's fields in a `Stack`.
- **Do not use it**: To filter a list; that is `FilterBar`.
- **Props**: `hint` helps before a mistake; `invalid` marks one. Say what is wrong in a `Banner` with `tone="error"`.
- **Accessibility**: The label, hint and invalid state are tied to the control. A group's legend is its name.
