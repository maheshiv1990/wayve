import { describe, expect, it } from "vitest";
import indexHtml from "../../index.html?raw";
import {
  APP_SHELL_MARKUP,
  CRAWLER_END,
  CRAWLER_START,
  servesCrawlerPage,
  toAppShell,
} from "../../vite-plugins/appShell";

// The crawler text index.html shows non-JS visitors on the home page. It must
// never reach app.html, which every other route serves.
const CRAWLER_TEXT = "An end-to-end encrypted workspace";

describe("app shell (app.html)", () => {
  const shell = toAppShell(indexHtml);

  it("index.html still carries the crawler text between the markers", () => {
    const start = indexHtml.indexOf(CRAWLER_START);
    const end = indexHtml.indexOf(CRAWLER_END);
    expect(start).toBeGreaterThan(-1);
    expect(end).toBeGreaterThan(start);
    const block = indexHtml.slice(start, end);
    expect(block).toContain(CRAWLER_TEXT);
    expect(block).toContain('href="/privacy"');
  });

  it("drops the crawler text and markers, and adds the loading shell", () => {
    expect(shell).not.toContain(CRAWLER_TEXT);
    expect(shell).not.toContain('href="/privacy"');
    expect(shell).not.toContain(CRAWLER_START);
    expect(shell).not.toContain(CRAWLER_END);
    expect(shell).toContain(APP_SHELL_MARKUP);
    expect(shell).toContain('class="boot-shell"');
  });

  it("keeps everything outside the markers byte-for-byte", () => {
    const before = indexHtml.slice(0, indexHtml.indexOf(CRAWLER_START));
    const after = indexHtml.slice(
      indexHtml.indexOf(CRAWLER_END) + CRAWLER_END.length
    );
    expect(shell.startsWith(before)).toBe(true);
    expect(shell.endsWith(after)).toBe(true);
    // The pre-paint theme script is unchanged, so prod's CSP hash still
    // matches, and the app still boots from the same entry module.
    expect(shell).toContain('localStorage.getItem("wayve-theme")');
    expect(shell).toContain('<div id="root">');
    expect(shell).toContain('src="/src/main.tsx"');
  });

  it("refuses an index.html without the markers", () => {
    expect(() => toAppShell('<div id="root"><main>x</main></div>')).toThrow(
      /crawler-content/
    );
    expect(() => toAppShell(`${CRAWLER_END} x ${CRAWLER_START}`)).toThrow(
      /crawler-content/
    );
  });

  it("serves the crawler page on the home page only", () => {
    expect(servesCrawlerPage("/")).toBe(true);
    expect(servesCrawlerPage("/?utm_source=x")).toBe(true);
    expect(servesCrawlerPage("/index.html")).toBe(true);
    for (const route of [
      "/scheduler",
      "/emails",
      "/login",
      "/privacy",
      "/organization/home",
      "/scheduler?view=week",
    ]) {
      expect(servesCrawlerPage(route)).toBe(false);
    }
  });

  it("gives a signed-in browser the shell on the home page too", () => {
    expect(servesCrawlerPage("/", "rwayve_auth=eyJhbGci.x.y")).toBe(false);
    expect(servesCrawlerPage("/", "theme=dark; rwayve_auth=abc==; x=1")).toBe(
      false
    );
    // No cookie, other cookies, or the empty cookie logout leaves behind.
    expect(servesCrawlerPage("/", undefined)).toBe(true);
    expect(servesCrawlerPage("/", "theme=dark")).toBe(true);
    expect(servesCrawlerPage("/", "rwayve_auth=")).toBe(true);
    expect(servesCrawlerPage("/", "rwayve_auth_old=abc")).toBe(true);
  });
});
