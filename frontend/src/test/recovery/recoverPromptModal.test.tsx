import { describe, expect, it, vi } from "vitest";
import { render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import RecoverPromptModal from "../../recovery/RecoverPromptModal";

const renderModal = (onStartFresh = vi.fn().mockResolvedValue(undefined)) => {
  render(
    <RecoverPromptModal
      userId={1}
      email="user@example.com"
      onUnlocked={vi.fn()}
      onStartFresh={onStartFresh}
      onLogout={vi.fn()}
    />
  );
  return onStartFresh;
};

const openStartFresh = () =>
  userEvent.click(screen.getByRole("button", { name: "Don't have your phrase?" }));

describe("RecoverPromptModal start fresh", () => {
  it("needs the password and the acknowledgement before it runs", async () => {
    const onStartFresh = renderModal();
    await openStartFresh();

    const start = screen.getByRole("button", { name: "Start fresh" });
    expect(start).toBeDisabled();

    await userEvent.type(
      screen.getByLabelText("Your current password"),
      "my-password-123"
    );
    expect(start).toBeDisabled();

    await userEvent.click(screen.getByRole("checkbox"));
    expect(start).toBeEnabled();

    await userEvent.click(start);
    expect(onStartFresh).toHaveBeenCalledWith("my-password-123");
  });

  it("shows why it was refused", async () => {
    renderModal(
      vi
        .fn()
        .mockRejectedValue(
          new Error("Enter your current password to change your recovery key.")
        )
    );
    await openStartFresh();
    await userEvent.type(screen.getByLabelText("Your current password"), "wrong");
    await userEvent.click(screen.getByRole("checkbox"));
    await userEvent.click(screen.getByRole("button", { name: "Start fresh" }));

    expect(
      await screen.findByText(
        "Enter your current password to change your recovery key."
      )
    ).toBeInTheDocument();
  });

  it("goes back to the phrase form", async () => {
    renderModal();
    await openStartFresh();
    await userEvent.click(screen.getByRole("button", { name: "Back" }));
    expect(screen.getByRole("button", { name: "Unlock" })).toBeInTheDocument();
  });
});
