import { PRESETS } from "./themePresets";
import { useCustomTheme } from "./useCustomTheme";

import "./themeGallery.css";

const GROUPS: { mode: "light" | "dark"; label: string }[] = [
  { mode: "light", label: "Light themes" },
  { mode: "dark", label: "Dark themes" },
];

// The dropdown's order: light themes, then dark.
const ORDERED = GROUPS.flatMap(({ mode }) =>
  PRESETS.filter((p) => p.mode === mode)
);

// Settings › Appearance › Theme › Color theme: a dropdown of the curated
// presets. Choosing applies the theme to the whole app at once; picking
// System / Light / Dark above clears the dropdown.
export default function ThemeGallery() {
  const { choice, setChoice, resetUi } = useCustomTheme();
  const shownId = choice.kind === "preset" ? choice.presetId : "";
  const active = PRESETS.find((p) => p.id === shownId) ?? null;

  const apply = (presetId: string) => {
    if (!presetId) return;
    setChoice({ kind: "preset", presetId });
    // Per-role color overrides would otherwise tint over the preset.
    resetUi();
  };

  // Up / Down step through the themes in dropdown order, applying each one.
  // Handled here because a closed <select> on macOS opens its menu on an arrow
  // key instead of moving, so the page wouldn't follow.
  const step = (e: React.KeyboardEvent<HTMLSelectElement>) => {
    if (e.key !== "ArrowDown" && e.key !== "ArrowUp") return;
    if (e.altKey || e.metaKey) return; // Alt/Cmd+arrow still opens the menu.
    e.preventDefault();
    const index = ORDERED.findIndex((p) => p.id === shownId);
    const next =
      e.key === "ArrowDown"
        ? Math.min(ORDERED.length - 1, index + 1)
        : index === -1
          ? 0
          : Math.max(0, index - 1);
    apply(ORDERED[next].id);
  };

  return (
    <div className="theme-gallery">
      <div className="theme-gallery-picker">
        <label htmlFor="theme-gallery-select" className="theme-font-label">
          Color theme
        </label>
        <select
          id="theme-gallery-select"
          className="theme-gallery-select"
          value={shownId}
          onChange={(e) => apply(e.target.value)}
          onKeyDown={step}
        >
          {!active && <option value="">Choose a theme…</option>}
          {GROUPS.map(({ mode, label }) => (
            <optgroup key={mode} label={label}>
              {PRESETS.filter((p) => p.mode === mode).map((p) => (
                <option key={p.id} value={p.id}>
                  {p.name}
                </option>
              ))}
            </optgroup>
          ))}
        </select>
        <p className="theme-ui-font-note">
          {active
            ? active.description
            : `${PRESETS.length} light and dark themes. Pick one to apply it.`}
        </p>
      </div>
    </div>
  );
}
