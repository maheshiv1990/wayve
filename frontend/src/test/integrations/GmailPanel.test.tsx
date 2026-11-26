import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import GmailPanel from "../../integrations/GmailPanel";

vi.mock("../../api/email", () => ({
  getAccounts: vi.fn().mockResolvedValue([]),
  deleteAccount: vi.fn().mockResolvedValue(undefined),
  getGmailConnectUrl: vi
    .fn()
    .mockResolvedValue("https://accounts.google.com/o/oauth2/v2/auth?x=1"),
  getOutlookConnectUrl: vi
    .fn()
    .mockResolvedValue("https://login.microsoftonline.com/authorize?x=1"),
}));
import {
  deleteAccount,
  getAccounts,
  getGmailConnectUrl,
  getOutlookConnectUrl,
} from "../../api/email";

const setAccounts = (v: unknown) =>
  (
    getAccounts as unknown as { mockResolvedValue: (v: unknown) => void }
  ).mockResolvedValue(v);

const connectGmail = () =>
  screen.findByRole("button", { name: /connect gmail account/i });

describe("GmailPanel", () => {
  beforeEach(() => setAccounts([]));
  afterEach(() => {
    vi.clearAllMocks();
    vi.restoreAllMocks();
  });

  it("shows only the connect rows when no mailbox is attached", async () => {
    render(<GmailPanel />);
    expect(await connectGmail()).toBeInTheDocument();
    expect(
      screen.getByText("Connect a Google Workspace account")
    ).toBeInTheDocument();
    expect(
      screen.getByRole("button", { name: /connect outlook account/i })
    ).toBeInTheDocument();
    expect(
      screen.queryByRole("button", { name: /^remove /i })
    ).not.toBeInTheDocument();
  });

  it("lists owned mailboxes with their provider and a Primary badge", async () => {
    setAccounts([
      {
        id: 1,
        email: "me@fluxze.com",
        is_owner: true,
        is_primary: true,
        provider: "google",
      },
      {
        id: 2,
        email: "work@fluxze.com",
        is_owner: true,
        provider: "microsoft",
      },
    ]);
    render(<GmailPanel />);
    expect(await screen.findByText("me@fluxze.com")).toBeInTheDocument();
    expect(screen.getByText("Primary")).toBeInTheDocument();
    expect(screen.getByText("Gmail")).toBeInTheDocument();
    expect(screen.getByText("Outlook")).toBeInTheDocument();
    expect(
      screen.getByText("Connect another Google Workspace account")
    ).toBeInTheDocument();
  });

  it("offers Remove for added mailboxes but never for the primary one", async () => {
    setAccounts([
      { id: 1, email: "me@fluxze.com", is_owner: true, is_primary: true },
      { id: 2, email: "work@fluxze.com", is_owner: true },
    ]);
    render(<GmailPanel />);
    expect(
      await screen.findByRole("button", { name: "Remove work@fluxze.com" })
    ).toBeInTheDocument();
    expect(
      screen.queryByRole("button", { name: "Remove me@fluxze.com" })
    ).not.toBeInTheDocument();
  });

  it("removes a mailbox after confirmation", async () => {
    vi.spyOn(window, "confirm").mockReturnValue(true);
    const onChange = vi.fn();
    setAccounts([{ id: 2, email: "work@fluxze.com", is_owner: true }]);
    render(<GmailPanel onChange={onChange} />);
    await userEvent.click(
      await screen.findByRole("button", { name: "Remove work@fluxze.com" })
    );
    await waitFor(() => expect(deleteAccount).toHaveBeenCalledWith(2));
    await waitFor(() =>
      expect(screen.queryByText("work@fluxze.com")).not.toBeInTheDocument()
    );
    expect(onChange).toHaveBeenLastCalledWith(false);
  });

  it("keeps the mailbox when the confirmation is declined", async () => {
    vi.spyOn(window, "confirm").mockReturnValue(false);
    setAccounts([{ id: 2, email: "work@fluxze.com", is_owner: true }]);
    render(<GmailPanel />);
    await userEvent.click(
      await screen.findByRole("button", { name: "Remove work@fluxze.com" })
    );
    expect(deleteAccount).not.toHaveBeenCalled();
    expect(screen.getByText("work@fluxze.com")).toBeInTheDocument();
  });

  it("does not list shared-only inboxes", async () => {
    setAccounts([{ id: 2, email: "support@fluxze.com", is_owner: false }]);
    render(<GmailPanel />);
    await connectGmail();
    expect(screen.queryByText("support@fluxze.com")).not.toBeInTheDocument();
  });

  it("starts the Gmail OAuth redirect on Connect", async () => {
    render(<GmailPanel />);
    await userEvent.click(await connectGmail());
    await waitFor(() => expect(getGmailConnectUrl).toHaveBeenCalledTimes(1));
  });

  it("starts the Outlook OAuth redirect on Connect", async () => {
    render(<GmailPanel />);
    await userEvent.click(
      await screen.findByRole("button", { name: /connect outlook account/i })
    );
    await waitFor(() => expect(getOutlookConnectUrl).toHaveBeenCalledTimes(1));
  });
});
