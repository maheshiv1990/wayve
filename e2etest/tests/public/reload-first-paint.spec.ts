import { test, expect, type Page } from "@playwright/test";

// The home page's HTML carries a short text block (app name, description,
// privacy link) for non-JS crawlers — Google's OAuth branding check reads it.
// Every other address is served app.html, which swaps that block for a
// text-free loading shell, so reloading a page never flashes the crawler text
// before React mounts. See frontend/vite-plugins/appShell.ts.

const CRAWLER_TEXT = "An end-to-end encrypted workspace";

// Installed before any page script runs: records whether the crawler text is
// ever visible, on every DOM change and every frame until well after mount.
async function watchForCrawlerText(page: Page) {
  await page.addInitScript((text) => {
    const w = window as unknown as { __sawCrawlerText: boolean };
    w.__sawCrawlerText = false;
    const check = () => {
      if (document.body?.innerText.includes(text)) w.__sawCrawlerText = true;
    };
    new MutationObserver(check).observe(document, {
      childList: true,
      subtree: true,
      characterData: true,
    });
    document.addEventListener("DOMContentLoaded", check);
    const tick = () => {
      check();
      if (performance.now() < 5000) requestAnimationFrame(tick);
    };
    requestAnimationFrame(tick);
  }, CRAWLER_TEXT);
}

const sawCrawlerText = (page: Page) =>
  page.evaluate(
    () => (window as unknown as { __sawCrawlerText: boolean }).__sawCrawlerText,
  );

test.describe("reload first paint", () => {
  test("the home page HTML keeps the crawler text", async ({ request }) => {
    const res = await request.get("/");
    expect(res.ok()).toBe(true);
    const html = await res.text();
    expect(html).toContain(CRAWLER_TEXT);
    expect(html).toContain('href="/privacy"');
  });

  for (const route of ["/scheduler", "/emails", "/login", "/privacy"]) {
    test(`${route} HTML carries the loading shell, not the crawler text`, async ({
      request,
    }) => {
      const res = await request.get(route);
      expect(res.ok()).toBe(true);
      const html = await res.text();
      expect(html).not.toContain(CRAWLER_TEXT);
      expect(html).toContain('class="boot-shell"');
    });

    test(`reloading ${route} never shows the crawler text`, async ({
      page,
    }) => {
      await watchForCrawlerText(page);
      await page.goto(route, { waitUntil: "load" });
      await page.reload({ waitUntil: "load" });
      // Let React mount and any auth redirect settle.
      await page.waitForTimeout(1500);
      expect(await sawCrawlerText(page)).toBe(false);
    });
  }
});
