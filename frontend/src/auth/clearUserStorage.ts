import { clearOrgKeys } from "../orgKeys/orgKeyStore";

// CASA 6.6.1: user data must not stay in the browser after logout. This removes
// the keys the page-specific cleanups don't own. A new storage key that holds
// user data (names, titles, ids, tokens) is added here; pure layout and theme
// preferences are not.

// localStorage keys removed as they are.
const LOCAL_KEYS = [
  // Open tab paths and titles (ticket and story titles).
  "wayve.tabs.v1",
  "wayve.rightGroup.v1",
  // Calendar names and the event-to-calendar map.
  "wayve.scheduler.calendars",
  "wayve.scheduler.eventCalendars",
];

// localStorage keys removed by prefix: one key per domain or per user id.
const LOCAL_PREFIXES = [
  // Org domain name, its DNS challenge token and verified date.
  "rwayve.orgDomain.",
  // Has-mailbox flag, with and without the user id suffix.
  "rwayve.emailHasAccounts",
];

// sessionStorage outlives a logout within the same tab.
const SESSION_PREFIXES = [
  // Meeting and task ids already alerted, snoozed or dismissed.
  "rwayve.reminderPopups.",
  // Error-log session id: the next user must not share it.
  "rwayve.errorlog.session",
];

function sweep(
  storage: Storage,
  keys: readonly string[],
  prefixes: readonly string[]
): void {
  // Collect first: removing while iterating shifts the indices.
  const stale: string[] = [...keys];
  for (let i = 0; i < storage.length; i += 1) {
    const key = storage.key(i);
    if (key && prefixes.some((prefix) => key.startsWith(prefix))) {
      stale.push(key);
    }
  }
  for (const key of stale) storage.removeItem(key);
}

/** The synchronous part: every leftover localStorage and sessionStorage key. */
export function clearUserWebStorage(): void {
  try {
    sweep(localStorage, LOCAL_KEYS, LOCAL_PREFIXES);
  } catch {
    // Storage unavailable (private mode): nothing was stored there.
  }
  try {
    sweep(sessionStorage, [], SESSION_PREFIXES);
  } catch {
    // Storage unavailable (private mode): nothing was stored there.
  }
}

/**
 * Remove the signed-out user's leftover data from this browser: the web-storage
 * keys above and the cached org master private key. Resolves when the
 * IndexedDB wipe has finished; it never rejects, so it cannot block logout.
 */
export async function clearUserStorage(): Promise<void> {
  clearUserWebStorage();
  await clearOrgKeys();
}
