import { useEffect, useState } from "react";
import { Navigate } from "react-router-dom";

import SettingsShell from "../profile/SettingsShell";
import { useAuth } from "../auth/useAuth";
import { homePathForUser } from "../auth/accountHome";
import {
  getPublicSite,
  putPublicSite,
  type PublicSite,
} from "../api/platformUi";
import ColorGrid from "../theme/ColorGrid";
import type { ThemeMode } from "../theme/customThemeShared";
import {
  DEFAULT_INPUT,
  cssColorToHex,
  generatePalette,
} from "../theme/palette";
import {
  PUBLIC_DEFAULT_BG_DARK,
  PUBLIC_DEFAULT_BG_LIGHT,
  PUBLIC_DEFAULT_FONT_STACK,
  PUBLIC_FONT_OPTIONS,
  applyPublicSite,
  publicFontStack,
} from "../theme/publicSite";
import "../theme/themeCustomizer.css";
import "./publicPagesSettings.css";

const EMPTY: PublicSite = { font_key: null, bg_light: null, bg_dark: null };

type Pick = { hue: number; chroma: number; mode: ThemeMode };

const same = (a: PublicSite, b: PublicSite) =>
  a.font_key === b.font_key &&
  a.bg_light === b.bg_light &&
  a.bg_dark === b.bg_dark;

// A grid dot becomes the page surface the app's theme palette derives for that
// hue and strength, rather than the vivid dot itself, so the page text stays
// readable whichever dot is picked.
const backgroundForPick = (p: Pick) =>
  cssColorToHex(
    generatePalette({ ...DEFAULT_INPUT, hue: p.hue, chroma: p.chroma }, p.mode)
      .surface ?? "",
    p.mode === "light" ? PUBLIC_DEFAULT_BG_LIGHT : PUBLIC_DEFAULT_BG_DARK
  );

function BackgroundRow({
  label,
  value,
  fallback,
  onChange,
}: {
  label: string;
  value: string | null;
  fallback: string;
  onChange: (next: string | null) => void;
}) {
  return (
    <div className="pps-bg-row">
      <input
        type="color"
        aria-label={`${label} color`}
        value={value ?? fallback}
        onChange={(e) => onChange(e.target.value.toLowerCase())}
      />
      <div className="pps-bg-text">
        <span className="pps-bg-label">{label}</span>
        <span className="pps-bg-value">{value ?? `Default (${fallback})`}</span>
      </div>
      {value && (
        <button
          type="button"
          className="pps-btn pps-btn--ghost"
          onClick={() => onChange(null)}
        >
          Reset
        </button>
      )}
    </div>
  );
}

// Settings › Public Pages: the platform owner sets the font and the light/dark
// background of every signed-out page (landing, pricing, support, docs, login,
// register, …). Saved to the backend and served in /api/config, so visitors
// see it on their next page load.
export default function PublicPagesSettings() {
  const { user } = useAuth();
  const isOwner =
    user?.scope === "platform" && user?.effective_role === "owner";

  const [saved, setSaved] = useState<PublicSite | null>(null);
  const [draft, setDraft] = useState<PublicSite>(EMPTY);
  const [pick, setPick] = useState<Pick>({
    hue: DEFAULT_INPUT.hue,
    chroma: DEFAULT_INPUT.chroma,
    mode: "light",
  });
  const [saving, setSaving] = useState(false);
  const [status, setStatus] = useState<{
    kind: "ok" | "error";
    text: string;
  } | null>(null);

  useEffect(() => {
    if (!isOwner) return;
    let cancelled = false;
    getPublicSite()
      .then((site) => {
        if (cancelled) return;
        setSaved(site);
        setDraft(site);
      })
      .catch(() => {
        if (!cancelled)
          setStatus({ kind: "error", text: "Couldn't load the current look." });
      });
    return () => {
      cancelled = true;
    };
  }, [isOwner]);

  if (!isOwner) return <Navigate to={homePathForUser(user)} replace />;

  const dirty = saved !== null && !same(saved, draft);

  const onGrid = (next: Pick) => {
    setPick(next);
    const hex = backgroundForPick(next);
    setDraft((d) =>
      next.mode === "light" ? { ...d, bg_light: hex } : { ...d, bg_dark: hex }
    );
    setStatus(null);
  };

  const update = (patch: Partial<PublicSite>) => {
    setDraft((d) => ({ ...d, ...patch }));
    setStatus(null);
  };

  const save = async () => {
    setSaving(true);
    setStatus(null);
    try {
      const res = await putPublicSite(draft);
      setSaved(res);
      setDraft(res);
      // This tab's public pages pick it up at once; visitors on next load.
      applyPublicSite({
        fontKey: res.font_key,
        bgLight: res.bg_light,
        bgDark: res.bg_dark,
      });
      setStatus({
        kind: "ok",
        text: "Saved. Visitors see it on their next page load.",
      });
    } catch (err) {
      setStatus({
        kind: "error",
        text: err instanceof Error ? err.message : "Couldn't save.",
      });
    } finally {
      setSaving(false);
    }
  };

  const fontStack =
    publicFontStack(draft.font_key) ?? PUBLIC_DEFAULT_FONT_STACK;

  return (
    <SettingsShell title="Public Pages">
      <p className="pps-intro">
        The look of every signed-out page: the landing page, pricing, support,
        docs, and the sign-in and registration pages. Only the platform owner
        can change it.
      </p>

      <section className="settings-card">
        <h2 className="settings-card-title">Preview</h2>
        <div className="pps-preview" style={{ fontFamily: fontStack }}>
          <div
            className="pps-preview-pane pps-preview-pane--light"
            style={{ background: draft.bg_light ?? PUBLIC_DEFAULT_BG_LIGHT }}
          >
            <span className="pps-preview-mode">Light mode</span>
            <strong>Your work, in one place.</strong>
            <span>Email, chat, calendar and tasks together.</span>
          </div>
          <div
            className="pps-preview-pane pps-preview-pane--dark"
            style={{ background: draft.bg_dark ?? PUBLIC_DEFAULT_BG_DARK }}
          >
            <span className="pps-preview-mode">Dark mode</span>
            <strong>Your work, in one place.</strong>
            <span>Email, chat, calendar and tasks together.</span>
          </div>
        </div>
      </section>

      <section className="settings-card">
        <h2 className="settings-card-title">Background</h2>
        <p className="theme-ui-font-note">
          Pick a dot: the bright upper half sets the light-mode background, the
          darker lower half the dark-mode one. Use the swatches below for an
          exact color.
        </p>
        <ColorGrid
          hue={pick.hue}
          chroma={pick.chroma}
          mode={pick.mode}
          onChange={onGrid}
        />
        <div className="pps-bg-rows">
          <BackgroundRow
            label="Light mode"
            value={draft.bg_light}
            fallback={PUBLIC_DEFAULT_BG_LIGHT}
            onChange={(v) => update({ bg_light: v })}
          />
          <BackgroundRow
            label="Dark mode"
            value={draft.bg_dark}
            fallback={PUBLIC_DEFAULT_BG_DARK}
            onChange={(v) => update({ bg_dark: v })}
          />
        </div>
      </section>

      <section className="settings-card">
        <h2 className="settings-card-title">Font</h2>
        <div
          className="theme-font-tiles"
          role="radiogroup"
          aria-label="Public pages font"
        >
          {PUBLIC_FONT_OPTIONS.map((o) => {
            const selected = (draft.font_key ?? null) === o.key;
            return (
              <label
                key={o.key ?? "default"}
                className={`theme-font-tile${selected ? " is-selected" : ""}`}
                style={{ fontFamily: o.stack }}
              >
                <input
                  type="radio"
                  name="public-font"
                  value={o.key ?? "default"}
                  checked={selected}
                  onChange={() => update({ font_key: o.key })}
                />
                <span>{o.label}</span>
                {selected && (
                  <svg viewBox="0 0 24 24" aria-hidden="true">
                    <path d="M5 12.5l4.5 4.5L19 7.5" />
                  </svg>
                )}
              </label>
            );
          })}
        </div>
      </section>

      <div className="pps-actions">
        {status && (
          <span
            className={`pps-status pps-status--${status.kind}`}
            role={status.kind === "error" ? "alert" : "status"}
          >
            {status.text}
          </span>
        )}
        <button
          type="button"
          className="pps-btn pps-btn--ghost"
          disabled={!dirty || saving}
          onClick={() => saved && setDraft(saved)}
        >
          Discard
        </button>
        <button
          type="button"
          className="pps-btn pps-btn--primary"
          disabled={!dirty || saving}
          onClick={() => void save()}
        >
          {saving ? "Saving…" : "Save"}
        </button>
      </div>
    </SettingsShell>
  );
}
