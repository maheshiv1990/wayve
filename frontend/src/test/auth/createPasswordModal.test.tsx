// After a Google signup saves its recovery phrase, it is offered a password.
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { cleanup, render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";

const changePassword = vi.fn();
const buildLoginWrapForPassword = vi.fn();
vi.mock("../../api/Auth", () => ({
  changePassword: (...a: unknown[]) => changePassword(...a),
}));
vi.mock("../../orgKeys/memberLogin", () => ({
  buildLoginWrapForPassword: (...a: unknown[]) =>
    buildLoginWrapForPassword(...a),
}));

import CreatePasswordModal from "../../recovery/CreatePasswordModal";

const WRAP = { iv: "i", ct: "c", salt: "s", iterations: 600000 };

beforeEach(() => {
  changePassword.mockReset().mockResolvedValue({});
  buildLoginWrapForPassword.mockReset().mockResolvedValue(WRAP);
});
afterEach(cleanup);

const renderModal = (onDone = vi.fn()) => {
  render(<CreatePasswordModal userId={5} email="ada@x.test" onDone={onDone} />);
  return onDone;
};

const fill = async (pw: string, confirm: string) => {
  await userEvent.type(screen.getByLabelText("Password"), pw);
  await userEvent.type(screen.getByLabelText("Confirm password"), confirm);
  await userEvent.click(
    screen.getByRole("button", { name: "Create password" })
  );
};

describe("CreatePasswordModal", () => {
  it("creates the password and keeps the key unlockable with it", async () => {
    const onDone = renderModal();
    await fill("secret-pass-123", "secret-pass-123");

    expect(buildLoginWrapForPassword).toHaveBeenCalledWith(
      5,
      "ada@x.test",
      "secret-pass-123"
    );
    expect(changePassword).toHaveBeenCalledWith(
      "ada@x.test",
      null,
      "secret-pass-123",
      WRAP
    );
    expect(onDone).toHaveBeenCalled();
  });

  it("refuses passwords that don't match", async () => {
    const onDone = renderModal();
    await fill("secret-pass-123", "secret-pass-124");

    expect((await screen.findByRole("alert")).textContent).toBe(
      "Passwords do not match"
    );
    expect(changePassword).not.toHaveBeenCalled();
    expect(onDone).not.toHaveBeenCalled();
  });

  it("refuses a short password", async () => {
    renderModal();
    await fill("abc", "abc");
    expect((await screen.findByRole("alert")).textContent).toMatch(
      /at least 12/
    );
    expect(changePassword).not.toHaveBeenCalled();
  });

  it("shows the server's error and stays open", async () => {
    changePassword.mockRejectedValue(new Error("Server said no"));
    const onDone = renderModal();
    await fill("secret-pass-123", "secret-pass-123");
    expect((await screen.findByRole("alert")).textContent).toBe(
      "Server said no"
    );
    expect(onDone).not.toHaveBeenCalled();
  });

  it("can be skipped", async () => {
    const onDone = renderModal();
    await userEvent.click(screen.getByRole("button", { name: "Skip for now" }));
    expect(onDone).toHaveBeenCalled();
    expect(changePassword).not.toHaveBeenCalled();
  });
});
