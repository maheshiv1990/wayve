// Anything with optional names: a board member, the signed-in user, a profile.
type Named = {
  first_name?: string | null;
  last_name?: string | null;
  username?: string | null;
};

// Initials for a person's avatar: the first letters of their first and last
// name ("Mahesh Gunturi" → "MG"). With no name on file, the first letters of
// the parts of their username or address ("jane.doe@…" → "JD"), else its
// first letter ("maheshiv90@…" → "M").
export function initialsOf(
  user: Named | null | undefined,
  fallback: string
): string {
  const first = user?.first_name?.trim() ?? "";
  const last = user?.last_name?.trim() ?? "";
  if (first || last) {
    return `${first.charAt(0)}${last.charAt(0)}`.toUpperCase();
  }
  const base = (user?.username?.trim() || fallback).split("@")[0];
  const parts = base.split(/[\s._-]+/).filter(Boolean);
  const letters =
    parts.length > 1 ? parts[0].charAt(0) + parts[1].charAt(0) : base.charAt(0);
  return letters.toUpperCase();
}
