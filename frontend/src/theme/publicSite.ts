// The public (signed-out) pages' look — landing, marketing, pricing, docs and
// the auth pages — set by the platform owner on Settings › Public Pages and
// served in GET /api/config. It is written to <html> as CSS variables plus a
// data attribute per field, and publicSite.css applies each override only
// while its attribute is present, so an unset field leaves the built-in design
// (gradients included) untouched. The signed-in app never reads these.

import type { PublicSiteLook } from "../config/runtimeConfig";
import { FONT_OPTIONS } from "./platformFonts";
import "./publicSite.css";

// The public pages' own default faces, shown on the editor and its preview.
export const PUBLIC_DEFAULT_FONT_STACK =
  '"IBM Plex Sans", system-ui, -apple-system, sans-serif';
export const PUBLIC_DEFAULT_BG_LIGHT = "#ffffff";
export const PUBLIC_DEFAULT_BG_DARK = "#000000";

// IBM Plex is the public default already, so it isn't offered again.
export const PUBLIC_FONT_OPTIONS = [
  { key: null, label: "Site default", stack: PUBLIC_DEFAULT_FONT_STACK },
  ...FONT_OPTIONS.filter((o) => o.key !== "ibm-plex").map((o) => ({
    key: o.key as string | null,
    label: o.key === "system" ? "System" : o.label,
    stack: o.stack,
  })),
];

const HEX = /^#[0-9a-f]{6}$/i;

export function publicFontStack(key: string | null | undefined): string | null {
  if (!key) return null;
  return FONT_OPTIONS.find((o) => o.key === key)?.stack ?? null;
}

function setOrClear(name: string, attr: string, value: string | null) {
  const root = document.documentElement;
  if (value) {
    root.style.setProperty(name, value);
    root.setAttribute(attr, "");
  } else {
    root.style.removeProperty(name);
    root.removeAttribute(attr);
  }
}

export function applyPublicSite(look: PublicSiteLook): void {
  // Re-validated here so nothing but a hex color or a known stack reaches CSS.
  const color = (c: string | null) => (c && HEX.test(c) ? c : null);
  setOrClear("--public-bg-light", "data-public-bg-light", color(look.bgLight));
  setOrClear("--public-bg-dark", "data-public-bg-dark", color(look.bgDark));
  setOrClear(
    "--public-font",
    "data-public-font",
    publicFontStack(look.fontKey)
  );
}
