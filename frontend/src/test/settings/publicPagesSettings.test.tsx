// Settings › Public Pages: platform owner only; it saves the signed-out pages'
// font and backgrounds and applies them to <html> for publicSite.css.
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter, Route, Routes } from "react-router-dom";

const getPublicSite = vi.fn();
const putPublicSite = vi.fn();
vi.mock("../../api/platformUi", async (original) => ({
  ...(await original<Record<string, unknown>>()),
  getPublicSite: () => getPublicSite(),
  putPublicSite: (site: unknown) => putPublicSite(site),
}));

let user: Record<string, unknown> | null = null;
vi.mock("../../auth/useAuth", () => ({ useAuth: () => ({ user }) }));

import PublicPagesSettings from "../../settings/PublicPagesSettings";
import { applyPublicSite } from "../../theme/publicSite";

const OWNER = {
  id: 1,
  scope: "platform",
  effective_role: "owner",
  account_type: "platform_admin",
};

function renderPage() {
  return render(
    <MemoryRouter initialEntries={["/platform/public-pages"]}>
      <Routes>
        <Route
          path="/platform/public-pages"
          element={<PublicPagesSettings />}
        />
        <Route path="*" element={<p>bounced</p>} />
      </Routes>
    </MemoryRouter>
  );
}

beforeEach(() => {
  user = OWNER;
  getPublicSite
    .mockReset()
    .mockResolvedValue({ font_key: null, bg_light: null, bg_dark: null });
  putPublicSite.mockReset().mockImplementation(async (site) => site);
});

afterEach(() => {
  applyPublicSite({ fontKey: null, bgLight: null, bgDark: null });
});

describe("PublicPagesSettings", () => {
  it("bounces anyone but the platform owner", () => {
    user = { ...OWNER, effective_role: "admin" };
    renderPage();
    expect(screen.getByText("bounced")).toBeTruthy();
    expect(getPublicSite).not.toHaveBeenCalled();
  });

  it("saves a font and background and applies them to the page", async () => {
    renderPage();
    const save = await screen.findByRole("button", { name: "Save" });
    await waitFor(() => expect(getPublicSite).toHaveBeenCalled());
    expect((save as HTMLButtonElement).disabled).toBe(true);

    await userEvent.click(screen.getByRole("radio", { name: "Serif" }));
    const dark = screen.getByLabelText("Dark mode color") as HTMLInputElement;
    // <input type=color> has no typing; fire the change the picker would.
    const { fireEvent } = await import("@testing-library/react");
    fireEvent.change(dark, { target: { value: "#102030" } });

    await userEvent.click(save);

    await waitFor(() =>
      expect(putPublicSite).toHaveBeenCalledWith({
        font_key: "serif",
        bg_light: null,
        bg_dark: "#102030",
      })
    );
    const root = document.documentElement;
    await waitFor(() =>
      expect(root.hasAttribute("data-public-font")).toBe(true)
    );
    expect(root.hasAttribute("data-public-bg-dark")).toBe(true);
    expect(root.hasAttribute("data-public-bg-light")).toBe(false);
    expect(root.style.getPropertyValue("--public-bg-dark")).toBe("#102030");
  });

  it("never writes a non-hex color to the page", () => {
    applyPublicSite({ fontKey: "nope", bgLight: "red;}", bgDark: null });
    const root = document.documentElement;
    expect(root.hasAttribute("data-public-bg-light")).toBe(false);
    expect(root.hasAttribute("data-public-font")).toBe(false);
  });
});
