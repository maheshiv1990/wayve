// The connected-accounts list on Settings › Storage & Usage: a personal
// account's primary email (its own sign-in address, `is_primary` from
// GET /api/accounts) never gets a Remove button. The server refuses the
// delete too; this keeps the control from being offered at all.
import { describe, expect, it, vi } from "vitest";
import { render, screen } from "@testing-library/react";
import { MemoryRouter } from "react-router-dom";

const mockAuth = {
  user: {
    id: 7,
    email: "me@example.test",
    account_type: "personal",
    scope: "personal",
    permissions: [],
  },
};
vi.mock("../../auth/useAuth", () => ({ useAuth: () => mockAuth }));

vi.mock("../../api/email", () => ({
  getAccounts: vi.fn().mockResolvedValue([
    { id: 1, email: "me@example.test", is_primary: true },
    { id: 2, email: "work@example.test", is_primary: false },
  ]),
  deleteAccount: vi.fn(),
}));
vi.mock("../../api/billing", () => ({
  getSubscription: vi.fn().mockResolvedValue({ subscription: null }),
  listInvoices: vi.fn().mockResolvedValue([]),
}));
vi.mock("../../api/profile", () => ({
  getProfile: vi.fn().mockResolvedValue({}),
  putChatEncryptFiles: vi.fn(),
  putMeetingAlertMinutes: vi.fn(),
}));
vi.mock("../../api/support", () => ({
  listMyTickets: vi.fn().mockResolvedValue([]),
}));
vi.mock("../../api/admin", () => ({
  deleteMyAccount: vi.fn(),
  deleteMyOrganization: vi.fn(),
  updateMyOrganization: vi.fn(),
}));

import Settings from "../../profile/Settings";

describe("Primary mailbox in Settings", () => {
  it("offers Remove for added mailboxes but never for the primary email", async () => {
    render(
      <MemoryRouter>
        <Settings section="usage" />
      </MemoryRouter>
    );

    const extra = await screen.findByText("work@example.test");
    const primary = screen.getByText("me@example.test");

    const rowOf = (el: HTMLElement) => el.closest(".settings-account");
    expect(
      rowOf(extra)?.querySelector(".settings-account-delete")
    ).toBeTruthy();
    expect(
      rowOf(primary)?.querySelector(".settings-account-delete")
    ).toBeNull();
    expect(screen.getAllByRole("button", { name: "Remove" })).toHaveLength(1);
  });
});
