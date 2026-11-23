import { describe, expect, it } from "vitest";
import { render, screen } from "@testing-library/react";
import { APP_LOADERS, SPLIT_APPS } from "../components/LayoutConfig";
import {
  bootPreloadPath,
  loadOrganizationAdminHome,
  loadPlatformAdminHome,
  loaderForPath,
} from "../routes/routePreload";
import PageLoading from "../components/PageLoading";

describe("loaderForPath", () => {
  it("maps each sidebar page to the same loader its lazy() uses", () => {
    expect(loaderForPath("/scheduler")).toBe(APP_LOADERS.scheduler);
    expect(loaderForPath("/emails")).toBe(APP_LOADERS.emails);
    expect(loaderForPath("/user-stories")).toBe(APP_LOADERS.userstories);
    expect(loaderForPath("/ai-chat")).toBe(APP_LOADERS.aichat);
  });

  it("covers every SPLIT_APPS page except the root", () => {
    for (const app of SPLIT_APPS.filter((a) => a.path !== "/")) {
      expect(loaderForPath(app.path), app.path).not.toBeNull();
    }
  });

  it("maps the home pages App.tsx declares itself", () => {
    expect(loaderForPath("/home")).toBe(APP_LOADERS.home);
    expect(loaderForPath("/organization/home")).toBe(loadOrganizationAdminHome);
    expect(loaderForPath("/platform/home")).toBe(loadPlatformAdminHome);
  });

  it("tolerates a trailing slash and letter case", () => {
    expect(loaderForPath("/scheduler/")).toBe(APP_LOADERS.scheduler);
    expect(loaderForPath("/Scheduler")).toBe(APP_LOADERS.scheduler);
  });

  it("preloads nothing for the root, sub-routes or unknown paths", () => {
    // `/` is the public home (or a redirect); sub-routes render other chunks.
    expect(loaderForPath("/")).toBeNull();
    expect(loaderForPath("/tickets/12")).toBeNull();
    expect(loaderForPath("/user-stories/4")).toBeNull();
    expect(loaderForPath("/login")).toBeNull();
    expect(loaderForPath("/no-such-page")).toBeNull();
  });
});

describe("bootPreloadPath", () => {
  it("preloads the remembered home on a public entry page", () => {
    for (const entry of ["/", "/login", "/register", "/register-business"]) {
      expect(bootPreloadPath(entry, "/organization/home")).toBe(
        "/organization/home"
      );
    }
  });

  it("preloads the page itself everywhere else, or without a hint", () => {
    expect(bootPreloadPath("/scheduler", "/home")).toBe("/scheduler");
    expect(bootPreloadPath("/login", null)).toBe("/login");
    expect(bootPreloadPath("/", null)).toBe("/");
  });
});

describe("PageLoading", () => {
  it("announces a loading status without drawing a label", () => {
    const { container } = render(<PageLoading />);
    const status = screen.getByRole("status");
    expect(status.textContent).toBe("Loading…");
    expect(container.querySelector(".page-loading-label")).not.toBeNull();
    expect(status.className).toBe("page-loading");
  });

  it("fills the viewport in full-page mode", () => {
    render(<PageLoading fullPage />);
    expect(screen.getByRole("status").className).toContain(
      "page-loading--full"
    );
  });
});
