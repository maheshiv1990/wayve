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

// Backgrounds for initials avatars. Each is dark enough for white initials to
// stay above 4.5:1 contrast, and they're spread around the color wheel so
// neighbors in a list rarely match.
export const AVATAR_COLORS = [
  "#2563eb", // blue
  "#4f46e5", // indigo
  "#7c3aed", // violet
  "#9333ea", // purple
  "#c026d3", // fuchsia
  "#db2777", // pink
  "#e11d48", // rose
  "#dc2626", // red
  "#c2410c", // orange
  "#b45309", // amber
  "#15803d", // green
  "#0f766e", // teal
] as const;

// The same person always gets the same color: `key` (their user id, or a name
// when no id is known) is hashed onto the palette. Stable across pages and
// reloads, so a color is something you learn to recognize.
export function avatarColor(key: string | number): string {
  const text = String(key);
  let hash = 0;
  for (let i = 0; i < text.length; i += 1) {
    hash = (hash * 31 + text.charCodeAt(i)) | 0;
  }
  return AVATAR_COLORS[Math.abs(hash) % AVATAR_COLORS.length];
}
