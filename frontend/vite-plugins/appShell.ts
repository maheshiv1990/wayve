// app.html: index.html with the crawler text swapped for a text-free loading
// shell.
//
// index.html's #root holds the app name, a description and a privacy link for
// non-JS crawlers (Google's OAuth branding check reads the home page). Served
// for every address, that text flashed on every reload of every page until
// React mounted. Now only the home page (`/`) gets index.html; every other
// address gets app.html, which this module derives from index.html so the two
// can never drift: same <head>, same pre-paint theme script (and so the same
// CSP hash), same entry bundle.
//
// Kept free of Node and Vite imports so the unit test and vite.config.ts can
// both use it.

export const CRAWLER_START = "<!-- crawler-content:start -->";
export const CRAWLER_END = "<!-- crawler-content:end -->";

/** The served file name of the derived shell. */
export const APP_SHELL_FILE = "app.html";

/**
 * Shown in place of the crawler text. Nothing is visible for the first second,
 * so a normal load goes straight from blank to the page; a slow one shows a
 * small spinner. The background follows the pre-paint `data-theme`, so a dark
 * theme doesn't flash white before the stylesheet arrives. React replaces the
 * whole block (including the <style>) on mount.
 */
export const APP_SHELL_MARKUP = `<style>
        html[data-theme="dark"] body { background: #081229; }
        .boot-shell {
          position: fixed;
          inset: 0;
          display: flex;
          align-items: center;
          justify-content: center;
          opacity: 0;
          animation: boot-shell-in 0.2s ease 1s forwards;
        }
        .boot-shell::after {
          content: "";
          width: 28px;
          height: 28px;
          border-radius: 50%;
          border: 3px solid rgba(100, 116, 139, 0.25);
          border-top-color: #64748b;
          animation: boot-shell-spin 0.8s linear infinite;
        }
        @keyframes boot-shell-in { to { opacity: 1; } }
        @keyframes boot-shell-spin { to { transform: rotate(360deg); } }
        @media (prefers-reduced-motion: reduce) {
          .boot-shell::after { animation: none; }
        }
      </style>
      <div class="boot-shell" role="status" aria-label="Loading Hadal"></div>
      <noscript>Hadal needs JavaScript to run.</noscript>`;

/**
 * index.html → app.html: replaces everything between the crawler-content
 * markers with {@link APP_SHELL_MARKUP}. Throws when the markers are missing
 * or out of order, so a build can never ship an app.html that still carries
 * the crawler text.
 */
export function toAppShell(indexHtml: string): string {
  const start = indexHtml.indexOf(CRAWLER_START);
  const end = indexHtml.indexOf(CRAWLER_END);
  if (start === -1 || end === -1 || end < start) {
    throw new Error(
      `index.html must wrap its crawler text in ${CRAWLER_START} … ${CRAWLER_END}`
    );
  }
  return (
    indexHtml.slice(0, start) +
    APP_SHELL_MARKUP +
    indexHtml.slice(end + CRAWLER_END.length)
  );
}

/** The session cookie (AUTH_COOKIE_NAME in wayve-security/src/jwt.rs). */
export const SESSION_COOKIE = "rwayve_auth";

/** Whether a Cookie header carries a non-empty session cookie. */
export function hasSessionCookie(cookieHeader: string | undefined): boolean {
  if (!cookieHeader) return false;
  return cookieHeader.split(";").some((part) => {
    const [name, ...value] = part.trim().split("=");
    return name === SESSION_COOKIE && value.join("=") !== "";
  });
}

/**
 * Whether a document request for `url` (path plus optional query) gets the
 * crawler page. Only the home page does, and only for a browser without a
 * session cookie: a signed-in user is about to be redirected to their home, so
 * they get the shell instead. nginx.prod.conf mirrors this in `location = /`.
 */
export function servesCrawlerPage(url: string, cookieHeader?: string): boolean {
  const path = url.split(/[?#]/, 1)[0];
  return (
    (path === "/" || path === "/index.html") && !hasSessionCookie(cookieHeader)
  );
}
