import React from "react";
import ReactDOM from "react-dom/client";
import App from "./App";
import "./index.css";

import { BrowserRouter } from "react-router-dom";
import { AuthProvider } from "./auth/AuthContext";
import { CallProvider } from "./call/CallContext";
import { CustomThemeProvider } from "./theme/CustomThemeContext";
import ThemeSyncBridge from "./theme/ThemeSyncBridge";
import { installDevLog } from "./utils/devlog";
import { installErrorReporter } from "./utils/errorReporter";
import { loadRuntimeConfig, runtimeConfig } from "./config/runtimeConfig";
import { applyPlatformFont, cachedFontKey } from "./theme/platformFonts";
import { applyTextSize, getTextSize } from "./theme/textSize";
import { applyPublicSite } from "./theme/publicSite";
import { applyRuntimeClass } from "./utils/desktop";
import { bootPreloadPath, preloadRoute } from "./routes/routePreload";
import { startBootMe } from "./auth/bootMe";
import { sessionHomePath } from "./auth/token";

installDevLog();
installErrorReporter();
// Tags <html> with is-desktop/is-web (+ data-platform) so stylesheets can fork
// between the Electron shell and the browser in pure CSS.
applyRuntimeClass();

// Start downloading the current page's code now, so it arrives while the
// runtime config and the /api/me session check below are in flight rather than
// after them. A signed-in reload of / or /login preloads the home page it is
// about to be redirected to instead.
preloadRoute(bootPreloadPath(window.location.pathname, sessionHomePath()));
// And send the /api/me session check alongside /api/config instead of after it;
// AuthProvider picks up the response.
startBootMe();

// Runtime config (API/WS base + platform font) must resolve before the first
// render so the first request uses the right origin and the app paints without
// a font flash. `loadRuntimeConfig` never rejects, so the app always boots.
void loadRuntimeConfig().finally(() => {
  const cached = cachedFontKey();
  applyPlatformFont(cached !== null ? cached : runtimeConfig().fontKey);
  applyTextSize(getTextSize());
  applyPublicSite(runtimeConfig().publicSite);
  ReactDOM.createRoot(document.getElementById("root")!).render(
    <BrowserRouter>
      <CustomThemeProvider>
        <AuthProvider>
          <ThemeSyncBridge>
            <CallProvider>
              <App />
            </CallProvider>
          </ThemeSyncBridge>
        </AuthProvider>
      </CustomThemeProvider>
    </BrowserRouter>
  );
});
