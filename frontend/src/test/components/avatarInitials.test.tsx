// Avatar with no picture: white initials on blue, from the explicit initials
// or else the name; with neither, the gray silhouette.
import { describe, expect, it } from "vitest";
import { render } from "@testing-library/react";
import Avatar from "../../components/Avatar";

const circle = (container: HTMLElement) =>
  container.firstElementChild as HTMLElement;

describe("Avatar without a picture", () => {
  it("shows the given initials on blue", () => {
    const { container } = render(<Avatar name="x@y.z" initials="MG" />);
    expect(circle(container).textContent).toBe("MG");
    expect(circle(container).style.background).toBe("rgb(37, 99, 235)");
  });

  it("derives initials from the name when none are given", () => {
    const { container } = render(<Avatar name="Mahesh Gunturi" />);
    expect(circle(container).textContent).toBe("MG");
    const { container: email } = render(<Avatar name="maheshiv90@proton.me" />);
    expect(circle(email).textContent).toBe("M");
  });

  it("keeps the gray silhouette with no name at all", () => {
    const { container } = render(<Avatar />);
    expect(circle(container).textContent).toBe("");
    expect(circle(container).querySelector("svg")).not.toBeNull();
    expect(circle(container).style.background).toBe("rgb(148, 163, 184)");
  });
});
