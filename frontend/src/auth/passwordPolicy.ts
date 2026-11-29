// The one password-length rule for every form that sets a new password: signup,
// business signup, change, reset, recovery and the admin forms. Mirrors
// `MIN_PASSWORD_LEN` in `backend/crates/wayve-security/src/password.rs`.
//
// This check is not just UX: the browser turns the password into a derived auth
// key before sending it, so the server never sees the password and can't measure
// it. Existing shorter passwords still sign in; they just can't be set again.
export const MIN_PASSWORD_LENGTH = 12;

export const PASSWORD_LENGTH_MESSAGE = `Password must be at least ${MIN_PASSWORD_LENGTH} characters`;

// Counted in Unicode code points, the same as the server's `chars().count()`, so
// an accented or emoji password isn't measured differently on each side.
export function passwordTooShort(password: string): boolean {
  return [...password].length < MIN_PASSWORD_LENGTH;
}

// How long a password an admin set for someone else keeps working. Display
// only: the backend enforces it (TEMP_PASSWORD_TTL_HOURS in temp_password.rs).
export const TEMP_PASSWORD_VALID_HOURS = 72;
