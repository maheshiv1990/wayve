import { afterEach, describe, expect, it, vi } from "vitest";
import { render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter } from "react-router-dom";
import ForgotPassword from "../../auth/ForgotPassword";

vi.mock("../../api/Auth", () => ({
  forgotPassword: vi.fn(),
}));
import { forgotPassword } from "../../api/Auth";

const renderPage = () =>
  render(
    <MemoryRouter>
      <ForgotPassword />
    </MemoryRouter>
  );

describe("ForgotPassword page", () => {
  afterEach(() => vi.mocked(forgotPassword).mockReset());

  it("emails a reset link and shows the same message for any address", async () => {
    vi.mocked(forgotPassword).mockResolvedValue({ message: "ok" });
    renderPage();

    await userEvent.type(screen.getByLabelText("Email"), "  user@example.com ");
    await userEvent.click(
      screen.getByRole("button", { name: "Email me a reset link" })
    );

    expect(forgotPassword).toHaveBeenCalledWith("user@example.com");
    expect(await screen.findByRole("status")).toHaveTextContent(
      /If an account with a password exists/
    );
  });

  it("shows the error when the request fails", async () => {
    vi.mocked(forgotPassword).mockRejectedValue(new Error("Too many requests"));
    renderPage();

    await userEvent.type(screen.getByLabelText("Email"), "user@example.com");
    await userEvent.click(
      screen.getByRole("button", { name: "Email me a reset link" })
    );

    expect(await screen.findByText("Too many requests")).toBeInTheDocument();
  });

  it("still offers the recovery-phrase reset", () => {
    renderPage();
    expect(
      screen.getByRole("button", { name: "Reset with recovery phrase" })
    ).toBeInTheDocument();
  });
});
