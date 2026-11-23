import SettingsShell from "./SettingsShell";
import DateTimeSettings from "../theme/DateTimeSettings";
import FontSettings from "../theme/FontSettings";
import ThemeGallery from "../theme/ThemeGallery";
import ThemeModePicker from "../theme/ThemeModePicker";
import "../theme/themeCustomizer.css";

// A full page for the appearance settings, so Appearance navigates like My
// Profile / Integrations instead of expanding inline inside the sidebar. The
// color-grid theme editor moved to Settings › Public Pages (platform owner),
// where it sets the signed-out pages' backgrounds; users pick from the curated
// Color theme dropdown under the System / Light / Dark picker instead.
export default function Appearance() {
  return (
    <SettingsShell title="Appearance">
      <section className="settings-card">
        <h2 className="settings-card-title">Theme</h2>
        <ThemeModePicker />
        <ThemeGallery />
      </section>
      <FontSettings />
      <DateTimeSettings />
    </SettingsShell>
  );
}
