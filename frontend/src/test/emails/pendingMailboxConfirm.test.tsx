// The OAuth return for a mailbox connect only parks the grant; this dialog is
// what asks the signed-in user to confirm it. Pins that nothing is confirmed
// without the click, that the mailbox and account are both named, and that a
// refused grant (e.g. started by another account) surfaces the server's reason.
import { beforeEach, describe, expect, it, vi } from "vitest";
import { render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import PendingMailboxConfirm from "../../emails/PendingMailboxConfirm";

const api = vi.hoisted(() => ({
  getPendingMailbox: vi.fn(),
  confirmPendingMailbox: vi.fn(),
  cancelPendingMailbox: vi.fn(),
}));

vi.mock("../../api/pendingMailbox", async (importOriginal) => ({
  ...(await importOriginal<typeof import("../../api/pendingMailbox")>()),
  ...api,
}));

function setup() {
  const props = {
    grantId: "grant-123",
    accountEmail: "me@example.com",
    onConnected: vi.fn(),
    onError: vi.fn(),
    onDone: vi.fn(),
  };
  render(<PendingMailboxConfirm {...props} />);
  return props;
}

describe("PendingMailboxConfirm", () => {
  beforeEach(() => {
    vi.clearAllMocks();
    api.cancelPendingMailbox.mockResolvedValue(undefined);
  });

  it("names the mailbox and account, and confirms only on click", async () => {
    api.getPendingMailbox.mockResolvedValue({
      email: "box@gmail.com",
      provider: "google",
    });
    api.confirmPendingMailbox.mockResolvedValue(undefined);
    const props = setup();

    expect(await screen.findByText("box@gmail.com")).toBeInTheDocument();
    expect(screen.getByText("me@example.com")).toBeInTheDocument();
    expect(screen.getByText(/Gmail/)).toBeInTheDocument();
    expect(api.confirmPendingMailbox).not.toHaveBeenCalled();

    await userEvent.click(screen.getByRole("button", { name: "Connect" }));
    await waitFor(() => expect(props.onConnected).toHaveBeenCalled());
    expect(api.confirmPendingMailbox).toHaveBeenCalledWith("grant-123");
    expect(props.onDone).toHaveBeenCalled();
  });

  it("cancel discards the grant without connecting", async () => {
    api.getPendingMailbox.mockResolvedValue({
      email: "box@outlook.com",
      provider: "microsoft",
    });
    const props = setup();

    await userEvent.click(
      await screen.findByRole("button", { name: "Cancel" })
    );
    expect(api.cancelPendingMailbox).toHaveBeenCalledWith("grant-123");
    expect(api.confirmPendingMailbox).not.toHaveBeenCalled();
    expect(props.onDone).toHaveBeenCalled();
  });

  it("a grant refused by the server shows its reason and no dialog", async () => {
    api.getPendingMailbox.mockRejectedValue(
      new Error(
        "This mailbox connection was started from a different Hadal account"
      )
    );
    const props = setup();

    await waitFor(() =>
      expect(props.onError).toHaveBeenCalledWith(
        "This mailbox connection was started from a different Hadal account"
      )
    );
    expect(props.onDone).toHaveBeenCalled();
    expect(screen.queryByRole("button", { name: "Connect" })).toBeNull();
  });
});
