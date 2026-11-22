import { useEffect, useState, type CSSProperties } from "react";
import { getAuthToken } from "../auth/token";
import { PersonIcon } from "../icons";
import { avatarColor, initialsOf } from "../utils/initials";

// The avatar API requires an Authorization header, which a plain <img src> can't
// send, so the image is fetched with the Bearer token and rendered as a blob URL.
// With no picture (none uploaded, or the fetch failed) it shows the person's
// initials in white on a color of their own: `initials` when the caller knows the real name
// ("MG"), else derived from `name` ("Mahesh Gunturi" → "MG", an address → its
// first letter). With neither, a neutral gray silhouette.

type AvatarProps = {
  /** Display name or address; the initials come from it when `initials` is unset. */
  name?: string | null;
  /** Falsy renders the fallback only. */
  src?: string | null;
  size?: number;
  className?: string;
  /** Initials to show when there is no picture, from the person's real name. */
  initials?: string | null;
  /** Picks the initials' background color, usually the user id. Defaults to
   * the id in `src` (`/api/users/<id>/avatar`), else the name. */
  colorKey?: string | number | null;
};

// The user id in an avatar URL, so callers that pass `src` need no colorKey.
const AVATAR_URL_ID = /\/api\/users\/(\d+)\/avatar/;

export default function Avatar({
  name,
  src,
  size = 32,
  className,
  initials,
  colorKey,
}: AvatarProps) {
  const [objectUrl, setObjectUrl] = useState<string | null>(null);
  const letters =
    initials?.trim() || (name?.trim() ? initialsOf(null, name.trim()) : "");
  const colorSource =
    colorKey ?? src?.match(AVATAR_URL_ID)?.[1] ?? name?.trim() ?? letters;

  // The blob URL must be revoked on change and unmount or it leaks.
  useEffect(() => {
    if (!src) {
      setObjectUrl(null);
      return;
    }
    let cancelled = false;
    let created: string | null = null;
    setObjectUrl(null);
    void (async () => {
      try {
        const token = getAuthToken();
        const res = await fetch(src, {
          credentials: "include",
          headers: token ? { Authorization: `Bearer ${token}` } : undefined,
        });
        if (!res.ok) throw new Error(String(res.status));
        const blob = await res.blob();
        if (cancelled) return;
        created = URL.createObjectURL(blob);
        setObjectUrl(created);
      } catch {
        if (!cancelled) setObjectUrl(null);
      }
    })();
    return () => {
      cancelled = true;
      if (created) URL.revokeObjectURL(created);
    };
  }, [src]);

  const style: CSSProperties = {
    width: size,
    height: size,
    borderRadius: "50%",
    display: "inline-flex",
    alignItems: "center",
    justifyContent: "center",
    overflow: "hidden",
    flexShrink: 0,
    color: "#fff",
    // An uploaded picture can be a logo on a transparent background, usually dark
    // ink drawn for a light page. It sits on white so it stays visible in dark
    // mode and in any custom palette, and the ring gives the circle an edge where
    // the surface is white too. Opaque photos cover the backing completely.
    background: objectUrl
      ? "#fff"
      : letters
        ? avatarColor(colorSource)
        : "#94a3b8",
    boxShadow: objectUrl ? "0 0 0 1px var(--color-border)" : undefined,
    userSelect: "none",
  };

  return (
    <span className={className} style={style} aria-hidden="true">
      {objectUrl ? (
        <img
          src={objectUrl}
          alt=""
          width={size}
          height={size}
          style={{ width: "100%", height: "100%", objectFit: "cover" }}
        />
      ) : letters ? (
        <span
          style={{
            fontSize: Math.max(9, Math.round(size * 0.42)),
            fontWeight: 600,
            lineHeight: 1,
            letterSpacing: "0.02em",
          }}
        >
          {letters}
        </span>
      ) : (
        <PersonIcon size={Math.round(size * 0.6)} />
      )}
    </span>
  );
}
