import { describe, it, expect, vi, beforeEach } from "vitest";
import { render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";

vi.mock("../../api/mfa", () => ({
  requestSessionMode: vi.fn(),
  startTotpSetup: vi.fn(),
  activateTotp: vi.fn(),
}));

import * as mfa from "../../api/mfa";
import AdminMfaModal from "../../auth/AdminMfaModal";

const requestSessionMode = vi.mocked(mfa.requestSessionMode);
const startTotpSetup = vi.mocked(mfa.startTotpSetup);
const activateTotp = vi.mocked(mfa.activateTotp);

function renderModal(start: "verify" | "enroll") {
  const props = {
    onFinish: vi.fn(),
    onCancel: vi.fn(),
    onSignInAgain: vi.fn(),
  };
  render(<AdminMfaModal start={start} enterAdmin {...props} />);
  return props;
}

beforeEach(() => {
  vi.clearAllMocks();
});

describe("AdminMfaModal", () => {
  it("enters admin mode with a valid code", async () => {
    requestSessionMode.mockResolvedValue({
      ok: true,
      token: "admin-token",
      mode: "admin",
    });
    const { onFinish } = renderModal("verify");

    await userEvent.type(screen.getByLabelText("Code"), "123456");
    await userEvent.click(screen.getByRole("button", { name: "Verify" }));

    expect(requestSessionMode).toHaveBeenCalledWith("admin", "123456");
    expect(onFinish).toHaveBeenCalledWith("admin-token");
  });

  it("shows the server's message for a wrong code and clears the field", async () => {
    requestSessionMode.mockResolvedValue({
      ok: false,
      error: "mfa_invalid",
      message: "That code isn't valid.",
    });
    const { onFinish } = renderModal("verify");

    await userEvent.type(screen.getByLabelText("Code"), "000000");
    await userEvent.click(screen.getByRole("button", { name: "Verify" }));

    expect(await screen.findByText("That code isn't valid.")).toBeTruthy();
    expect((screen.getByLabelText("Code") as HTMLInputElement).value).toBe("");
    expect(onFinish).not.toHaveBeenCalled();
  });

  it("walks through setup and hands back the admin token once codes are saved", async () => {
    startTotpSetup.mockResolvedValue({
      ok: true,
      secret: "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP",
      otpauth_uri: "otpauth://totp/Hadal:a%40b.com?secret=X",
      qr_svg: "<svg></svg>",
    });
    activateTotp.mockResolvedValue({
      ok: true,
      recovery_codes: ["abcde-fghij", "klmno-pqrst"],
      token: "admin-token",
      mode: "admin",
    });
    const { onFinish } = renderModal("enroll");

    await userEvent.click(screen.getByRole("button", { name: "Set up" }));
    expect(screen.getByTestId("mfa-secret").textContent).toBe(
      "JBSW Y3DP EHPK 3PXP JBSW Y3DP EHPK 3PXP"
    );
    expect(screen.getByAltText(/QR code/)).toBeTruthy();

    await userEvent.type(screen.getByLabelText("Code from the app"), "654321");
    await userEvent.click(screen.getByRole("button", { name: "Turn on" }));
    expect(activateTotp).toHaveBeenCalledWith("654321", true);

    expect(await screen.findByText("abcde-fghij")).toBeTruthy();
    const done = screen.getByRole("button", { name: "Done" });
    expect((done as HTMLButtonElement).disabled).toBe(true);
    await userEvent.click(screen.getByRole("checkbox"));
    await userEvent.click(done);
    expect(onFinish).toHaveBeenCalledWith("admin-token");
  });

  it("asks for a fresh sign-in when setup needs one", async () => {
    startTotpSetup.mockResolvedValue({
      ok: false,
      error: "reauth_required",
      message: "Sign in again to set up two-factor authentication.",
    });
    const { onSignInAgain } = renderModal("enroll");

    await userEvent.click(screen.getByRole("button", { name: "Set up" }));
    await userEvent.click(
      await screen.findByRole("button", { name: "Sign in again" })
    );
    expect(onSignInAgain).toHaveBeenCalled();
  });

  it("moves to setup when the server says there is no factor yet", async () => {
    requestSessionMode.mockResolvedValue({
      ok: false,
      error: "mfa_enrollment_required",
      message: "Set up two-factor authentication to use admin mode.",
    });
    renderModal("verify");

    await userEvent.type(screen.getByLabelText("Code"), "123456");
    await userEvent.click(screen.getByRole("button", { name: "Verify" }));
    expect(await screen.findByRole("button", { name: "Set up" })).toBeTruthy();
  });
});
