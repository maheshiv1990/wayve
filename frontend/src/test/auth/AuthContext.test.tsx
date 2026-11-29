import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { render, screen, waitFor } from "@testing-library/react";
import { MemoryRouter } from "react-router-dom";
import { AuthProvider } from "../../auth/AuthContext";
import {
  clearAuthToken,
  getAuthToken,
  hasSessionHint,
  sessionHomePath,
  setAuthToken,
  setSessionHint,
} from "../../auth/token";
import { parseJwt } from "../../auth/bootToken";
import { useAuth } from "../../auth/useAuth";
import { clearKeys } from "../../crypto/keyStore";

// The real key store, with the wipe replaced by a spy so a test can see it ran.
vi.mock("../../crypto/keyStore", async (importOriginal) => ({
  ...(await importOriginal<typeof import("../../crypto/keyStore")>()),
  clearKeys: vi.fn(() => Promise.resolve()),
}));

// Tiny consumer that surfaces auth state for assertions.
function AuthProbe() {
  const { user } = useAuth();
  return (
    <div>
      <span data-testid="user-email">{user?.email ?? "anon"}</span>
      <span data-testid="user-id">{user?.id ?? -1}</span>
      <span data-testid="path">{window.location.pathname}</span>
      <span data-testid="search">{window.location.search}</span>
      <span data-testid="hash">{window.location.hash}</span>
    </div>
  );
}

// HS256 JWT signed with secret "secret" so the parser succeeds.
// payload: { "sub": 99, "email": "alice@example.com", "exp": 9999999999 }
const VALID_JWT =
  "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9." +
  "eyJzdWIiOjk5LCJlbWFpbCI6ImFsaWNlQGV4YW1wbGUuY29tIiwiZXhwIjo5OTk5OTk5OTk5fQ." +
  "Yfk2GANHfoqcl3T1jbBhHptPj0xK_e3pGE9pq5VtZ8I";

// Payload contains `-` in its base64url segment:
// { "sub": 99, "email": "alice@example.com", "exp": 9999999999, "nonce": " > " }
const BASE64URL_PAYLOAD_JWT =
  "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9." +
  "eyJzdWIiOjk5LCJlbWFpbCI6ImFsaWNlQGV4YW1wbGUuY29tIiwiZXhwIjo5OTk5OTk5OTk5LCJub25jZSI6IiA-ICJ9." +
  "signature";

const renderProvider = (initialUrl: string) => {
  // jsdom's location is read-only via assignment; replaceState works.
  window.history.replaceState({}, "", initialUrl);
  return render(
    <MemoryRouter>
      <AuthProvider>
        <AuthProbe />
      </AuthProvider>
    </MemoryRouter>
  );
};

describe("AuthContext.resolveBootToken", () => {
  beforeEach(() => {
    localStorage.clear();
    // /api/me succeeds by default so the background validator doesn't trip.
    vi.stubGlobal(
      "fetch",
      vi.fn().mockResolvedValue({
        ok: true,
        status: 200,
        json: async () => ({ id: 99, email: "alice@example.com" }),
      } as unknown as Response)
    );
  });

  afterEach(() => {
    clearAuthToken();
    vi.unstubAllGlobals();
  });

  it("does NOT consume ?token= on /reset-password (the bug we fixed)", () => {
    renderProvider(`/reset-password?token=${"a".repeat(64)}`);

    // localStorage must remain empty — this is the core regression check.
    expect(localStorage.getItem("token")).toBeNull();
    expect(screen.getByTestId("user-email").textContent).toBe("anon");

    // URL must keep the reset token so ResetPassword.tsx can read it.
    expect(window.location.pathname).toBe("/reset-password");
    expect(window.location.search).toContain("token=");
  });

  it("consumes #token= when #signup=true marker is present (Google signup)", async () => {
    renderProvider(`/home#signup=true&token=${VALID_JWT}`);

    expect(localStorage.getItem("token")).toBeNull();
    expect(getAuthToken()).toBe(VALID_JWT);
    // token fragment should be stripped from the URL.
    expect(window.location.search).not.toContain("token=");
    expect(window.location.hash).toBe("");

    // The user comes from /api/me, which is sent the URL token as a bearer.
    await waitFor(() =>
      expect(screen.getByTestId("user-email").textContent).toBe(
        "alice@example.com"
      )
    );
    expect(screen.getByTestId("user-id").textContent).toBe("99");
    const [url, init] = vi.mocked(fetch).mock.calls[0];
    expect(String(url)).toMatch(/\/api\/me$/);
    expect(
      (init as RequestInit).headers as Record<string, string>
    ).toMatchObject({ Authorization: `Bearer ${VALID_JWT}` });
  });

  it("renders no user until /api/me answers, even with a URL token", async () => {
    // A user guessed from the JWT has no role, mode or switch flag, and sent
    // landing redirects to the wrong page before /api/me corrected them.
    let answer: (r: Response) => void = () => {};
    vi.stubGlobal(
      "fetch",
      vi.fn().mockReturnValue(
        new Promise<Response>((resolve) => {
          answer = resolve;
        })
      )
    );
    renderProvider(`/home#sso=true&token=${VALID_JWT}`);
    expect(screen.getByTestId("user-email").textContent).toBe("anon");

    answer({
      ok: true,
      status: 200,
      json: async () => ({ id: 99, email: "alice@example.com" }),
    } as unknown as Response);
    await waitFor(() =>
      expect(screen.getByTestId("user-email").textContent).toBe(
        "alice@example.com"
      )
    );
  });

  it("expands the left sidebar on a Google signup/login landing", () => {
    localStorage.setItem("rwayve.sidebar.collapsed", "1"); // was collapsed
    renderProvider(`/home#signup=true&token=${VALID_JWT}`);

    // A fresh login resets the sidebar to expanded ("0") for all users.
    expect(localStorage.getItem("rwayve.sidebar.collapsed")).toBe("0");
  });

  it("does NOT touch the sidebar on a mailbox-connect (#connected) return", () => {
    localStorage.setItem("rwayve.sidebar.collapsed", "1");
    // #connected is a mid-session return from connecting a mailbox, not a login.
    renderProvider(`/emails#connected=true`);

    expect(localStorage.getItem("rwayve.sidebar.collapsed")).toBe("1");
  });

  it("does not consume OAuth tokens from the query string", () => {
    vi.stubGlobal(
      "fetch",
      vi.fn().mockResolvedValue({
        ok: false,
        status: 401,
        text: async () => "",
        json: async () => ({}),
      } as unknown as Response)
    );

    renderProvider(`/emails?connected=true&token=${VALID_JWT}`);
    expect(localStorage.getItem("token")).toBeNull();
    expect(screen.getByTestId("user-email").textContent).toBe("anon");
    expect(window.location.search).toContain("token=");
  });

  it("uses the in-memory token if present and no URL token", async () => {
    setAuthToken(VALID_JWT);
    renderProvider("/home");
    await waitFor(() =>
      expect(screen.getByTestId("user-email").textContent).toBe(
        "alice@example.com"
      )
    );
    const [, init] = vi.mocked(fetch).mock.calls[0];
    expect(
      (init as RequestInit).headers as Record<string, string>
    ).toMatchObject({ Authorization: `Bearer ${VALID_JWT}` });
  });

  it("decodes JWT payloads that use base64url characters", () => {
    // login() still reads the account type from the token it is handed.
    expect(parseJwt(BASE64URL_PAYLOAD_JWT)).toMatchObject({
      sub: 99,
      email: "alice@example.com",
    });
  });

  it("marks the browser as signed in once /api/me confirms a session", async () => {
    expect(hasSessionHint()).toBe(false);
    renderProvider("/home");
    await waitFor(() => expect(hasSessionHint()).toBe(true));
    // ...recording where this user lands, for the boot preload.
    expect(sessionHomePath()).toBe("/home");
  });

  it("drops the session hint when /api/me says 401", async () => {
    setSessionHint();
    vi.stubGlobal(
      "fetch",
      vi.fn().mockResolvedValue({
        ok: false,
        status: 401,
        text: async () => "",
        json: async () => ({}),
      } as unknown as Response)
    );
    renderProvider("/home");
    await waitFor(() => expect(hasSessionHint()).toBe(false));
  });

  it("clears stored token on /api/me 401 but does NOT hard-redirect", async () => {
    setAuthToken(VALID_JWT);
    vi.stubGlobal(
      "fetch",
      vi.fn().mockResolvedValue({
        ok: false,
        status: 401,
        text: async () => "",
        json: async () => ({}),
      } as unknown as Response)
    );

    renderProvider("/reset-password?token=abc");

    await waitFor(() => {
      expect(localStorage.getItem("token")).toBeNull();
    });
    // Path must remain /reset-password — the old bug used to redirect to /login.
    expect(window.location.pathname).toBe("/reset-password");
  });
});

describe("AuthContext.refresh", () => {
  function RefreshProbe() {
    const { user, refresh } = useAuth();
    return (
      <div>
        <span data-testid="lead">{user?.meeting_alert_minutes ?? "none"}</span>
        <button onClick={() => void refresh()}>refresh</button>
      </div>
    );
  }

  afterEach(() => {
    clearAuthToken();
    vi.unstubAllGlobals();
  });

  it("re-fetches /api/me on a cookie-only session (no in-memory token)", async () => {
    // After a reload the token isn't in memory; the session rides on the
    // cookie. refresh() used to bail here, so a saved setting looked reverted.
    let lead = 30;
    const fetchMock = vi.fn().mockImplementation(async () => ({
      ok: true,
      status: 200,
      json: async () => ({
        id: 99,
        email: "alice@example.com",
        meeting_alert_minutes: lead,
      }),
    }));
    vi.stubGlobal("fetch", fetchMock);
    window.history.replaceState({}, "", "/settings");
    render(
      <MemoryRouter>
        <AuthProvider>
          <RefreshProbe />
        </AuthProvider>
      </MemoryRouter>
    );
    expect(getAuthToken()).toBeNull();
    await waitFor(() =>
      expect(screen.getByTestId("lead").textContent).toBe("30")
    );

    lead = 15; // the server now has the saved value
    screen.getByText("refresh").click();

    await waitFor(() =>
      expect(screen.getByTestId("lead").textContent).toBe("15")
    );
  });
});

describe("AuthContext session expiry clears user storage (CASA 6.6.1)", () => {
  beforeEach(() => {
    localStorage.clear();
    sessionStorage.clear();
    vi.stubGlobal(
      "fetch",
      vi.fn().mockResolvedValue({
        ok: true,
        status: 200,
        json: async () => ({ id: 99, email: "alice@example.com" }),
      } as unknown as Response)
    );
  });

  afterEach(() => {
    clearAuthToken();
    vi.unstubAllGlobals();
  });

  it("removes tabs, calendars, the domain token and reminder ids", async () => {
    renderProvider(`/home#signup=true&token=${VALID_JWT}`);
    await waitFor(() =>
      expect(screen.getByTestId("user-email").textContent).toBe(
        "alice@example.com"
      )
    );
    localStorage.setItem("wayve.tabs.v1", '{"tabs":[{"title":"Ticket"}]}');
    localStorage.setItem("wayve.scheduler.calendars", '[{"name":"Mine"}]');
    localStorage.setItem("rwayve.orgDomain.acme.test", '{"token":"abc"}');
    localStorage.setItem("rwayve.sidebar.collapsed", "1");
    sessionStorage.setItem("rwayve.reminderPopups.dismissed", '["m1"]');

    window.dispatchEvent(new Event("rwayve:session-expired"));

    await waitFor(() =>
      expect(screen.getByTestId("user-email").textContent).toBe("anon")
    );
    expect(localStorage.getItem("wayve.tabs.v1")).toBeNull();
    expect(localStorage.getItem("wayve.scheduler.calendars")).toBeNull();
    expect(localStorage.getItem("rwayve.orgDomain.acme.test")).toBeNull();
    expect(
      sessionStorage.getItem("rwayve.reminderPopups.dismissed")
    ).toBeNull();
    // A device preference is not user data and stays.
    expect(localStorage.getItem("rwayve.sidebar.collapsed")).toBe("1");
  });

  it("wipes the cached private keys", async () => {
    renderProvider(`/home#signup=true&token=${VALID_JWT}`);
    await waitFor(() =>
      expect(screen.getByTestId("user-email").textContent).toBe(
        "alice@example.com"
      )
    );
    vi.mocked(clearKeys).mockClear();

    window.dispatchEvent(new Event("rwayve:session-expired"));

    await waitFor(() =>
      expect(screen.getByTestId("user-email").textContent).toBe("anon")
    );
    expect(clearKeys).toHaveBeenCalledTimes(1);
  });
});
