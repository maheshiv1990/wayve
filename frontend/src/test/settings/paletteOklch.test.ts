// cssColorToHex converts the palette's oklch() strings by math. Browsers read an
// oklch canvas fillStyle back as oklch(...), so the canvas path alone returned
// the fallback — which made every Public Pages grid pick save #ffffff.
import { describe, expect, it } from "vitest";

import {
  DEFAULT_INPUT,
  cssColorToHex,
  generatePalette,
} from "../../theme/palette";

const channels = (hex: string) =>
  [1, 3, 5].map((i) => parseInt(hex.slice(i, i + 2), 16));

describe("cssColorToHex with oklch()", () => {
  it("converts known OKLCH colors to sRGB hex", () => {
    expect(cssColorToHex("oklch(1 0 0)", "#123456")).toBe("#ffffff");
    expect(cssColorToHex("oklch(0 0 0)", "#123456")).toBe("#000000");
    // sRGB red is oklch(0.628 0.2577 29.23).
    const [r, g, b] = channels(cssColorToHex("oklch(0.628 0.2577 29.23)"));
    expect(r).toBeGreaterThan(250);
    expect(g).toBeLessThan(6);
    expect(b).toBeLessThan(6);
  });

  it("gives a tinted, non-fallback page color for a grid pick", () => {
    const pick = (mode: "light" | "dark") =>
      cssColorToHex(
        generatePalette({ ...DEFAULT_INPUT, hue: 20, chroma: 0.3 }, mode)
          .surface ?? "",
        "#123456"
      );
    const light = pick("light");
    const dark = pick("dark");
    expect(light).not.toBe("#123456");
    expect(light).not.toBe("#ffffff");
    expect(dark).not.toBe("#123456");
    // A warm hue: red channel leads in both modes.
    const [lr, , lb] = channels(light);
    const [dr, , db] = channels(dark);
    expect(lr).toBeGreaterThan(lb);
    expect(dr).toBeGreaterThan(db);
  });
});
