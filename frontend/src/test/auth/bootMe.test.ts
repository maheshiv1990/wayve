import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { startBootMe, takeBootMe } from "../../auth/bootMe";
import {
  clearAuthToken,
  hasSessionHint,
  sessionHomePath,
  setSessionHint,
} from "../../auth/token";

const BASE = import.meta.env.VITE_API_URL || "";

describe("early /api/me (bootMe)", () => {
  beforeEach(() => {
    vi.stubGlobal(
      "fetch",
      vi.fn().mockResolvedValue({ ok: true, status: 200 } as Response)
    );
    window.history.replaceState({}, "", "/scheduler");
    void takeBootMe(BASE); // drop anything a previous test left behind
  });

  afterEach(() => {
    vi.unstubAllGlobals();
  });

  it("sends /api/me with the session cookie at boot", () => {
    startBootMe();
    expect(fetch).toHaveBeenCalledTimes(1);
    const [url, init] = vi.mocked(fetch).mock.calls[0];
    expect(url).toBe(`${BASE}/api/me`);
    expect(init).toMatchObject({ credentials: "include" });
  });

  it("hands the response over exactly once", async () => {
    startBootMe();
    const first = takeBootMe(BASE);
    expect(first).not.toBeNull();
    expect((await first)?.status).toBe(200);
    expect(takeBootMe(BASE)).toBeNull();
  });

  it("is discarded when /api/config names a different API base", () => {
    startBootMe();
    expect(takeBootMe("https://api.elsewhere.example")).toBeNull();
    // ...and not offered again afterwards.
    expect(takeBootMe(BASE)).toBeNull();
  });

  it("is skipped on an SSO landing, whose token needs the bearer header", () => {
    window.history.replaceState({}, "", "/home#sso=true&token=abc");
    startBootMe();
    expect(fetch).not.toHaveBeenCalled();
    expect(takeBootMe(BASE)).toBeNull();
  });
});

describe("session hint", () => {
  afterEach(() => clearAuthToken());

  it("is set, read and cleared", () => {
    expect(hasSessionHint()).toBe(false);
    setSessionHint();
    expect(hasSessionHint()).toBe(true);
    expect(sessionHomePath()).toBeNull();
    clearAuthToken(); // logout and 401 both go through here
    expect(hasSessionHint()).toBe(false);
  });

  it("remembers the user's home path", () => {
    setSessionHint("/organization/home");
    expect(hasSessionHint()).toBe(true);
    expect(sessionHomePath()).toBe("/organization/home");
    clearAuthToken();
    expect(sessionHomePath()).toBeNull();
  });

  it("never hands back something that isn't a same-site path", () => {
    localStorage.setItem("hadal.session-hint", "//evil.example/x");
    expect(sessionHomePath()).toBeNull();
    localStorage.setItem("hadal.session-hint", "https://evil.example");
    expect(sessionHomePath()).toBeNull();
    setSessionHint("https://evil.example");
    expect(localStorage.getItem("hadal.session-hint")).toBe("1");
  });
});
