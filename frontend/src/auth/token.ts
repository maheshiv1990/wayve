let inMemoryToken: string | null = null;

// Coalesces "session expired" notifications: concurrent 401s should trigger a
// single soft logout, not a storm. Reset whenever a fresh token is set (a new
// login), so a later genuine expiry still notifies.
let sessionExpiredNotified = false;

export const getAuthToken = () => inMemoryToken;

export const setAuthToken = (token: string) => {
  inMemoryToken = token;
  sessionExpiredNotified = false;
};

export const clearAuthToken = () => {
  inMemoryToken = null;
  try {
    localStorage.removeItem("token");
  } catch {
    // Storage unavailable (private mode); nothing was stored there anyway.
  }
  clearSessionHint();
};

// "Probably signed in" hint. The session itself lives in an HttpOnly cookie
// that scripts can't see, so on a reload the app can't tell a signed-in user
// from a visitor until /api/me answers. This flag lets the public entry pages
// (/, /login, /register) wait for that answer instead of flashing the
// marketing page or the login form before redirecting a signed-in user.
// It is a UI hint only and grants nothing: set when a session is confirmed,
// cleared with the token on logout or a 401. A stale hint costs one /api/me
// round trip before the page renders.
//
// The value is the user's home path when known (e.g. "/organization/home"), so
// a reload of / or /login can start downloading that page's code at boot
// (routes/routePreload.ts); "1" when only the session is known.
const SESSION_HINT_KEY = "hadal.session-hint";

const readSessionHint = (): string | null => {
  try {
    return localStorage.getItem(SESSION_HINT_KEY);
  } catch {
    return null;
  }
};

export const hasSessionHint = (): boolean => !!readSessionHint();

/** The home path recorded with the hint, or null. */
export const sessionHomePath = (): string | null => {
  const value = readSessionHint();
  return value && value.startsWith("/") && !value.startsWith("//")
    ? value
    : null;
};

export const setSessionHint = (homePath?: string): void => {
  try {
    localStorage.setItem(
      SESSION_HINT_KEY,
      homePath && homePath.startsWith("/") ? homePath : "1"
    );
  } catch {
    // Storage unavailable: public pages just render without waiting.
  }
};

export const clearSessionHint = (): void => {
  try {
    localStorage.removeItem(SESSION_HINT_KEY);
  } catch {
    // Storage unavailable; nothing to clear.
  }
};

// Returns true only for the first caller after the last successful login —
// used to fire the `rwayve:session-expired` event exactly once per expiry.
export const noteSessionExpiredOnce = (): boolean => {
  if (sessionExpiredNotified) return false;
  sessionExpiredNotified = true;
  return true;
};
