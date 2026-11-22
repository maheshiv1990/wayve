// Avatar with no picture: white initials on the person's own color, from the
// explicit initials or else the name; with neither, the gray silhouette.
import { describe, expect, it } from "vitest";
import { render } from "@testing-library/react";
import Avatar from "../../components/Avatar";
import { AVATAR_COLORS, avatarColor } from "../../utils/initials";

const hexToRgb = (hex: string) => {
  const [r, g, b] = [1, 3, 5].map((i) => parseInt(hex.slice(i, i + 2), 16));
  return `rgb(${r}, ${g}, ${b})`;
};

const circle = (container: HTMLElement) =>
  container.firstElementChild as HTMLElement;

describe("Avatar without a picture", () => {
  it("shows the given initials on the person's own color", () => {
    const { container } = render(
      <Avatar name="x@y.z" initials="MG" colorKey={1} />
    );
    expect(circle(container).textContent).toBe("MG");
    expect(circle(container).style.background).toBe(hexToRgb(avatarColor(1)));
  });

  it("gives the same user the same color everywhere, and others other colors", () => {
    const one = render(<Avatar name="Ann" src="/api/users/7/avatar" />);
    const two = render(<Avatar name="ann@x.io" colorKey={7} />);
    expect(circle(one.container).style.background).toBe(
      circle(two.container).style.background
    );
    const colors = new Set(
      Array.from({ length: 24 }, (_, id) => avatarColor(id))
    );
    expect(colors.size).toBeGreaterThan(6);
    for (const color of colors) expect(AVATAR_COLORS).toContain(color);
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
