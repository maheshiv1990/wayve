import { beforeEach, describe, expect, it, vi } from "vitest";

const { clearOrgKeys } = vi.hoisted(() => ({
  clearOrgKeys: vi.fn(() => Promise.resolve()),
}));
vi.mock("../../orgKeys/orgKeyStore", () => ({ clearOrgKeys }));

import {
  clearUserStorage,
  clearUserWebStorage,
} from "../../auth/clearUserStorage";

describe("clearUserStorage (CASA 6.6.1)", () => {
  beforeEach(() => {
    localStorage.clear();
    sessionStorage.clear();
    clearOrgKeys.mockClear();
  });

  it("removes the user's leftover localStorage keys", () => {
    localStorage.setItem("wayve.tabs.v1", '{"tabs":[{"title":"Ticket"}]}');
    localStorage.setItem("wayve.rightGroup.v1", '{"tabs":[]}');
    localStorage.setItem("wayve.scheduler.calendars", '[{"name":"Mine"}]');
    localStorage.setItem("wayve.scheduler.eventCalendars", '{"1":"mine"}');
    localStorage.setItem("rwayve.orgDomain.acme.test", '{"token":"abc"}');
    localStorage.setItem("rwayve.orgDomain.other.test", '{"token":"def"}');
    localStorage.setItem("rwayve.emailHasAccounts.42", "1");
    localStorage.setItem("rwayve.emailHasAccounts", "1");

    clearUserWebStorage();

    expect(localStorage.length).toBe(0);
  });

  it("removes the reminder ids and error-log session from sessionStorage", () => {
    sessionStorage.setItem("rwayve.reminderPopups.dismissed", '["m1"]');
    sessionStorage.setItem("rwayve.reminderPopups.snoozed", '{"m2":1}');
    sessionStorage.setItem("rwayve.reminderPopups.notified", '["m3"]');
    sessionStorage.setItem("rwayve.reminderPopups.chimed", '["m4"]');
    sessionStorage.setItem("rwayve.errorlog.session", "s-1");

    clearUserWebStorage();

    expect(sessionStorage.length).toBe(0);
  });

  it("keeps device preferences, the downgrade guard and the logout reason", () => {
    localStorage.setItem("rwayve.sidebar.collapsed", "1");
    localStorage.setItem("rwayve.layout.split", "{}");
    localStorage.setItem("wayve.auth.v2:a@b.test", "1");
    sessionStorage.setItem("wayve-logout-reason", "idle");

    clearUserWebStorage();

    expect(localStorage.getItem("rwayve.sidebar.collapsed")).toBe("1");
    expect(localStorage.getItem("rwayve.layout.split")).toBe("{}");
    expect(localStorage.getItem("wayve.auth.v2:a@b.test")).toBe("1");
    expect(sessionStorage.getItem("wayve-logout-reason")).toBe("idle");
  });

  it("also wipes the cached org master key", async () => {
    localStorage.setItem("wayve.tabs.v1", "{}");

    await clearUserStorage();

    expect(localStorage.getItem("wayve.tabs.v1")).toBeNull();
    expect(clearOrgKeys).toHaveBeenCalledTimes(1);
  });
});
