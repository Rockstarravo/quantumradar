import { afterEach, expect, it } from "vitest";
import { cleanup, render } from "@testing-library/react";
import { DescriptionList } from "./DescriptionList";

afterEach(cleanup);

it("names each fact and leaves out the ones without a value", () => {
  const { container } = render(
    <DescriptionList
      facts={[
        { label: "Host", value: "web-1" },
        { label: "Curve", value: null },
        { label: "Library", value: undefined },
        { label: "Purpose", value: "" },
        { label: "Dropped", value: 0 },
      ]}
    />,
  );
  expect([...container.querySelectorAll("dt, dd")].map((e) => e.textContent)).toEqual(["Host", "web-1", "Dropped", "0"]);
});
