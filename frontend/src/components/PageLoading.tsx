import "./PageLoading.css";

/**
 * Placeholder while a page's code or the session check loads. Renders nothing
 * visible for the first 400ms, so a quick load goes straight to the page
 * instead of blinking a "Loading…" label; a slow one then fades in a small
 * spinner. The delay is pure CSS, so there are no timers to clean up. Screen
 * readers get a polite "Loading…" status either way.
 *
 * `fullPage` centres it in the viewport (route-level fallback, auth check);
 * otherwise it fills the pane it sits in.
 */
export default function PageLoading({
  fullPage = false,
}: {
  fullPage?: boolean;
}) {
  return (
    <div
      className={`page-loading${fullPage ? " page-loading--full" : ""}`}
      role="status"
      aria-live="polite"
    >
      <span className="page-loading-spinner" aria-hidden="true" />
      <span className="page-loading-label">Loading…</span>
    </div>
  );
}
