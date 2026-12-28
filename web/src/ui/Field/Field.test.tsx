import { afterEach, expect, it, vi } from "vitest";
import { cleanup, fireEvent, render, screen } from "@testing-library/react";
import { CheckField, Field, FieldGroup, SelectField } from "./Field";

afterEach(cleanup);

it("ties a text input to its label, hint and mistake", () => {
  const change = vi.fn();
  render(<Field label="Host name" value="a" onChange={change} hint="Such as web-1." invalid />);
  const input = screen.getByLabelText("Host name");
  expect(input.getAttribute("aria-invalid")).toBe("true");
  expect(document.getElementById(input.getAttribute("aria-describedby")!)?.textContent).toBe("Such as web-1.");
  fireEvent.change(input, { target: { value: "ab" } });
  expect(change).toHaveBeenCalledWith("ab");
});

it("leaves out what a control does not have", () => {
  render(
    <>
      <Field label="Group" value="" onChange={() => undefined} disabled />
      <SelectField label="Kind" value="b" options={[{ value: "b", label: "Host" }]} onChange={() => undefined} />
    </>,
  );
  for (const label of ["Group", "Kind"]) {
    const control = screen.getByLabelText(label);
    expect([control.getAttribute("aria-invalid"), control.getAttribute("aria-describedby")]).toEqual([null, null]);
  }
  expect(screen.getByLabelText("Group").hasAttribute("disabled")).toBe(true);
});

it("offers one of a list, and says what the choice does", () => {
  const change = vi.fn();
  const options = [
    { value: "1", label: "Every hour" },
    { value: "24", label: "Every day" },
  ];
  render(<SelectField label="Scan" value="24" options={options} onChange={change} hint="In UTC." invalid />);
  const select = screen.getByLabelText<HTMLSelectElement>("Scan");
  expect([select.value, select.getAttribute("aria-invalid")]).toEqual(["24", "true"]);
  expect(document.getElementById(select.getAttribute("aria-describedby")!)?.textContent).toBe("In UTC.");
  fireEvent.change(select, { target: { value: "1" } });
  expect(change).toHaveBeenCalledWith("1");
});

it("groups things to tick under one question", () => {
  const change = vi.fn();
  render(
    <FieldGroup legend="Look for" invalid>
      <CheckField label="Certificates" description="X.509 files" checked onChange={change} />
      <CheckField label="Keys" checked={false} onChange={change} />
    </FieldGroup>,
  );
  expect(screen.getByRole("group", { name: "Look for" }).getAttribute("aria-invalid")).toBe("true");
  fireEvent.click(screen.getByRole("checkbox", { name: /^Certificates/ }));
  fireEvent.click(screen.getByRole("checkbox", { name: "Keys" }));
  expect(change.mock.calls).toEqual([[false], [true]]);
});

it("is not marked as a mistake until it is one", () => {
  render(<FieldGroup legend="Folders">x</FieldGroup>);
  expect(screen.getByRole("group").getAttribute("aria-invalid")).toBeNull();
});
