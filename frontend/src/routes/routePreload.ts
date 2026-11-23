// Starts downloading the current page's code at boot.
//
// Each sidebar page is a code-split chunk that React.lazy only requests when
// the route first renders, and on a reload that render waits for /api/config
// and then /api/me. Calling the page's loader first (main.tsx) overlaps the
// chunk download with those two round trips, so the page is usually ready the
// moment the route renders instead of showing a loading state first. lazy()
// calls the same loader and gets the same, already-settled import.
//
// Only exact page paths are preloaded: sub-routes such as /tickets/12 render a
// different chunk, and preloading the board for them would waste bandwidth.

import { APP_LOADERS, SPLIT_APPS } from "../components/LayoutConfig";

type Loader = () => Promise<unknown>;

/** Loaders for the home pages App.tsx declares itself (not in SPLIT_APPS). */
export const loadOrganizationAdminHome = () =>
  import("../organization/OrganizationAdminHome");
export const loadPlatformAdminHome = () =>
  import("../organization/PlatformAdminHome");

const ROUTE_LOADERS: ReadonlyMap<string, Loader> = new Map<string, Loader>([
  ...SPLIT_APPS.filter((app) => app.path !== "/" && app.key in APP_LOADERS).map(
    (app): [string, Loader] => [
      app.path,
      APP_LOADERS[app.key as keyof typeof APP_LOADERS],
    ]
  ),
  ["/home", APP_LOADERS.home],
  ["/organization/home", loadOrganizationAdminHome],
  ["/platform/home", loadPlatformAdminHome],
]);

/** The loader for the page at `pathname`, or null if none is preloaded. */
export function loaderForPath(pathname: string): Loader | null {
  const path =
    pathname.length > 1 && pathname.endsWith("/")
      ? pathname.slice(0, -1)
      : pathname;
  return ROUTE_LOADERS.get(path.toLowerCase()) ?? null;
}

/** The public entry pages that send a signed-in user on to their home. */
const PUBLIC_ENTRY_PATHS = new Set([
  "/",
  "/login",
  "/register",
  "/register-business",
]);

/**
 * The page to preload at boot. On a public entry page with a known home (the
 * session hint), that's the home page the user is about to be redirected to;
 * otherwise the page itself.
 */
export function bootPreloadPath(
  pathname: string,
  homeFromHint: string | null
): string {
  return PUBLIC_ENTRY_PATHS.has(pathname) && homeFromHint
    ? homeFromHint
    : pathname;
}

/**
 * Begins loading the page at `pathname`. Fire-and-forget: a failed download is
 * ignored here; lazy() makes the same import when the route renders and the
 * route's error boundary reports it there, exactly as without the preload.
 */
export function preloadRoute(pathname: string): void {
  const load = loaderForPath(pathname);
  if (!load) return;
  load().catch(() => {});
}
