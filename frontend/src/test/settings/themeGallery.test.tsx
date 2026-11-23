// Appearance › Themes: a dropdown of every curated preset, grouped by light and
// dark. Choosing applies and saves the theme like any other.
import { render, screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { beforeEach, describe, expect, it } from "vitest";

import { CustomThemeProvider } from "../../theme/CustomThemeContext";
import ThemeGallery from "../../theme/ThemeGallery";
import ThemeModePicker from "../../theme/ThemeModePicker";
import { PRESETS } from "../../theme/themePresets";

const renderGallery = () =>
  render(
    <CustomThemeProvider>
      <ThemeModePicker />
      <ThemeGallery />
    </CustomThemeProvider>
  );

const select = () =>
  screen.getByRole("combobox", { name: "Color theme" }) as HTMLSelectElement;
const radio = (name: string) =>
  screen.getByRole("radio", { name }) as HTMLInputElement;

describe("ThemeGallery", () => {
  beforeEach(() => {
    localStorage.clear();
    document.documentElement.removeAttribute("data-theme");
    document.documentElement.removeAttribute("style");
  });

  it("lists every preset under its light or dark group", () => {
    renderGallery();
    const light = screen.getByRole("group", { name: "Light themes" });
    const dark = screen.getByRole("group", { name: "Dark themes" });
    for (const p of PRESETS) {
      const group = p.mode === "light" ? light : dark;
      // getByRole throws when the option isn't in this group.
      within(group).getByRole("option", { name: p.name });
    }
    expect(PRESETS.length).toBeGreaterThanOrEqual(22);
    expect(new Set(PRESETS.map((p) => p.id)).size).toBe(PRESETS.length);
    // Nothing chosen yet: a placeholder.
    expect(select().value).toBe("");
  });

  it("applies the chosen theme to the whole page at once", async () => {
    const user = userEvent.setup();
    renderGallery();
    const pageTheme = () => document.documentElement.getAttribute("data-theme");
    expect(radio("Light").checked).toBe(true);

    await user.selectOptions(select(), "ocean");
    expect(select().value).toBe("ocean");
    expect(pageTheme()).toBe("dark");
    expect(radio("Light").checked).toBe(false);
    expect(screen.getByText("Deep sea blue.")).toBeTruthy();

    await user.selectOptions(select(), "rose");
    expect(pageTheme()).toBe("light");
    expect(screen.getByText("Soft pink on white.")).toBeTruthy();
    expect(localStorage.getItem("wayve-custom-theme-v2")).toContain("rose");

    // Back to plain Light clears the dropdown.
    await user.click(radio("Light"));
    expect(select().value).toBe("");
  });

  it("steps through the themes with the arrow keys, applying each", async () => {
    const user = userEvent.setup();
    renderGallery();
    const ordered = [
      ...PRESETS.filter((p) => p.mode === "light"),
      ...PRESETS.filter((p) => p.mode === "dark"),
    ];
    const lastLight = PRESETS.filter((p) => p.mode === "light").length - 1;

    select().focus();
    await user.keyboard("{ArrowDown}");
    expect(select().value).toBe(ordered[0].id);
    expect(localStorage.getItem("wayve-custom-theme-v2")).toContain(
      ordered[0].id
    );
    await user.keyboard("{ArrowDown}");
    expect(select().value).toBe(ordered[1].id);
    expect(screen.getByText(ordered[1].description)).toBeTruthy();
    await user.keyboard("{ArrowUp}");
    expect(select().value).toBe(ordered[0].id);

    // Crossing from the last light theme into the first dark one flips the page.
    await user.selectOptions(select(), ordered[lastLight].id);
    expect(document.documentElement.getAttribute("data-theme")).toBe("light");
    await user.keyboard("{ArrowDown}");
    expect(select().value).toBe(ordered[lastLight + 1].id);
    expect(document.documentElement.getAttribute("data-theme")).toBe("dark");
  });
});
