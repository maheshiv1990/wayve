// Starts the /api/me session check at boot, in parallel with /api/config.
//
// main.tsx renders only after /api/config resolves, and AuthProvider then
// fetched /api/me from an effect, so a reload paid two round trips back to
// back before any signed-in page could render. startBootMe() sends /api/me at
// the same moment as /api/config; AuthProvider's first check takes that
// in-flight response instead of starting its own.
//
// Both requests use the same bootstrap base (VITE_API_URL, else same-origin).
// If /api/config later names a different API base, the early response is
// discarded and AuthProvider fetches from the configured one as before.

let pending: { base: string; response: Promise<Response> } | null = null;

const bootstrapBase = (): string => import.meta.env.VITE_API_URL || "";

/**
 * Sends the early /api/me. Skipped when the URL fragment carries a token (an
 * SSO landing): that check must send the token as a bearer header, which the
 * AuthProvider bootstrap does itself.
 */
export function startBootMe(): void {
  if (new URLSearchParams(window.location.hash.slice(1)).has("token")) return;
  const base = bootstrapBase();
  const response = fetch(`${base}/api/me`, { credentials: "include" });
  // Errors surface to whoever takes the promise; don't report it as unhandled
  // if nobody does.
  response.catch(() => {});
  pending = { base, response };
}

/**
 * The early /api/me response, at most once, and only if it went to `apiBase`
 * (the resolved API base). Null when there is none to take.
 */
export function takeBootMe(apiBase: string): Promise<Response> | null {
  const early = pending;
  pending = null;
  if (!early || early.base !== apiBase) return null;
  return early.response;
}
