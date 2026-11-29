// A temporary password (one an admin set) signs in only as far as a "choose a
// new password" step: the app isn't entered until it has been replaced.
import { afterEach, describe, expect, it, vi } from "vitest";
import { render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter } from "react-router-dom";
import Login from "../../auth/Login";
import { AuthProvider } from "../../auth/AuthContext";
import { clearAuthToken, getAuthToken } from "../../auth/token";

vi.mock("../../api/Auth", () => ({
  getMe: vi.fn().mockResolvedValue({ ok: false, status: 401 }),
  login: vi.fn(),
  logout: vi.fn().mockResolvedValue(undefined),
  changePassword: vi.fn(),
  saveUserPublicKey: vi.fn(),
}));
import {
  changePassword as apiChangePassword,
  getMe as apiGetMe,
  login as apiLogin,
  logout as apiLogout,
} from "../../api/Auth";

vi.mock("../../orgKeys/memberLogin", () => ({
  unwrapAndCacheMemberKeys: vi.fn(),
  buildLoginWrapForPassword: vi.fn(),
}));
import { buildLoginWrapForPassword } from "../../orgKeys/memberLogin";

// HS256 JWT so parseJwt yields claims: { "sub": 99, "email": "alice@example.com", "exp": 9999999999 }
const VALID_JWT =
  "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9." +
  "eyJzdWIiOjk5LCJlbWFpbCI6ImFsaWNlQGV4YW1wbGUuY29tIiwiZXhwIjo5OTk5OTk5OTk5fQ." +
  "Yfk2GANHfoqcl3T1jbBhHptPj0xK_e3pGE9pq5VtZ8I"; // gitleaks:allow

const TEMP = "temp-pass-12345";
const CHOSEN = "my-own-pass-67890";
const WRAP = { iv: "iv", ct: "ct", salt: "salt", iterations: 600000 };

const renderLogin = () =>
  render(
    <MemoryRouter initialEntries={["/login"]}>
      <AuthProvider>
        <Login />
      </AuthProvider>
    </MemoryRouter>
  );

async function signInWithTemporaryPassword() {
  vi.mocked(apiLogin).mockResolvedValue({
    token: VALID_JWT,
    account_type: "organization",
    password_change_required: true,
  });
  renderLogin();
  await userEvent.type(
    screen.getByPlaceholderText("Email or username"),
    "alice@example.com"
  );
  await userEvent.type(screen.getByPlaceholderText("Password"), TEMP);
  await userEvent.click(screen.getByRole("button", { name: /^login$/i }));
  await screen.findByRole("heading", { name: "Choose a new password" });
}

async function typeNewPassword(first: string, second: string) {
  await userEvent.type(screen.getByPlaceholderText("New password"), first);
  await userEvent.type(
    screen.getByPlaceholderText("Confirm new password"),
    second
  );
  await userEvent.click(
    screen.getByRole("button", { name: "Save and continue" })
  );
}

describe("signing in with a temporary password", () => {
  afterEach(() => {
    clearAuthToken();
    vi.clearAllMocks();
    vi.mocked(apiGetMe).mockResolvedValue({
      ok: false,
      status: 401,
    } as Response);
  });

  it("asks for a new password instead of entering the app", async () => {
    await signInWithTemporaryPassword();
    expect(getAuthToken()).toBeNull();
    expect(screen.queryByRole("button", { name: /^login$/i })).toBeNull();
  });

  it("changes the password, re-wraps the key, then signs in", async () => {
    vi.mocked(buildLoginWrapForPassword).mockResolvedValue(WRAP);
    vi.mocked(apiChangePassword).mockResolvedValue({ message: "ok" });
    await signInWithTemporaryPassword();
    await typeNewPassword(CHOSEN, CHOSEN);

    await waitFor(() => expect(getAuthToken()).toBe(VALID_JWT));
    expect(buildLoginWrapForPassword).toHaveBeenCalledWith(
      99,
      "alice@example.com",
      CHOSEN
    );
    expect(apiChangePassword).toHaveBeenCalledWith(
      "alice@example.com",
      TEMP,
      CHOSEN,
      WRAP
    );
  });

  it("refuses a mismatch, a short password and the temporary one again", async () => {
    await signInWithTemporaryPassword();

    await typeNewPassword(CHOSEN, `${CHOSEN}x`);
    expect(await screen.findByText("New passwords do not match")).toBeTruthy();

    for (const [value, message] of [
      ["short", /at least 12 characters/],
      [TEMP, /different from the temporary one/],
    ] as const) {
      await userEvent.clear(screen.getByPlaceholderText("New password"));
      await userEvent.clear(
        screen.getByPlaceholderText("Confirm new password")
      );
      await typeNewPassword(value, value);
      expect(await screen.findByText(message)).toBeTruthy();
    }
    expect(apiChangePassword).not.toHaveBeenCalled();
    expect(getAuthToken()).toBeNull();
  });

  it("stays on the step and shows the server's reason when the change fails", async () => {
    vi.mocked(buildLoginWrapForPassword).mockResolvedValue(null);
    vi.mocked(apiChangePassword).mockRejectedValue(
      new Error("This temporary password has expired.")
    );
    await signInWithTemporaryPassword();
    await typeNewPassword(CHOSEN, CHOSEN);

    expect(
      await screen.findByText("This temporary password has expired.")
    ).toBeTruthy();
    expect(getAuthToken()).toBeNull();
  });

  it("signs out when the step is cancelled", async () => {
    await signInWithTemporaryPassword();
    await userEvent.click(
      screen.getByRole("button", { name: /back to sign-in/i })
    );

    expect(apiLogout).toHaveBeenCalledTimes(1);
    expect(screen.getByRole("button", { name: /^login$/i })).toBeTruthy();
    expect(
      (screen.getByPlaceholderText("Password") as HTMLInputElement).value
    ).toBe("");
  });

  it("says so when the temporary password has expired", async () => {
    vi.mocked(apiLogin).mockResolvedValue({
      error: "temporary_password_expired",
      message: "This temporary password has expired. Ask your administrator.",
    });
    renderLogin();
    await userEvent.type(
      screen.getByPlaceholderText("Email or username"),
      "alice@example.com"
    );
    await userEvent.type(screen.getByPlaceholderText("Password"), TEMP);
    await userEvent.click(screen.getByRole("button", { name: /^login$/i }));

    expect(
      await screen.findByText(/temporary password has expired/i)
    ).toBeTruthy();
    expect(getAuthToken()).toBeNull();
  });

  it("ends a reloaded session that still has to change its password", async () => {
    vi.mocked(apiGetMe).mockResolvedValue({
      ok: true,
      status: 200,
      json: async () => ({
        id: 99,
        email: "alice@example.com",
        account_type: "organization",
        password_change_required: true,
      }),
    } as Response);
    renderLogin();

    await waitFor(() => expect(apiLogout).toHaveBeenCalledTimes(1));
    expect(screen.getByRole("button", { name: /^login$/i })).toBeTruthy();
  });
});
