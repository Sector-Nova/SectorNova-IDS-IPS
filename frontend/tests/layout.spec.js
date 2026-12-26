import { expect, test } from "@playwright/test";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const projectRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "../..");
const screenshotDir = path.join(projectRoot, "docs", "screenshots");
const baseURL = process.env.BASE_URL || "http://127.0.0.1:8000";
const widths = [360, 768, 1024, 1366, 1920];
const themes = ["light", "dark"];
const pages = [
  ["academy-home", "/"],
  ["academy-courses", "/courses"],
  ["academy-course-detail", "/courses/networking-basics"],
  ["academy-quiz", "/courses/networking-basics#quiz-1"],
  ["academy-progress", "/progress"],
  ["academy-profile", "/profile"],
  ["academy-login", "/login"],
  ["academy-register", "/register"],
  ["admin-overview", "/admin"],
  ["admin-live-alerts", "/admin/alerts"],
  ["admin-alert-detail", "/admin/alerts/1"],
  ["admin-traffic", "/admin/traffic"],
  ["admin-prevention", "/admin/prevention"],
  ["admin-access-monitor", "/admin/access"],
  ["admin-model-center", "/admin/models"],
  ["admin-reports", "/admin/reports"],
  ["admin-users", "/admin/users"],
  ["admin-settings", "/admin/settings"],
];

const fixBySelector = {
  "horizontal-scroll": "responsive-overrides.css: constrain root and flex/grid children with min-width: 0.",
  "topbar-content": "responsive-overrides.css: keep the sticky header in normal flow above the content.",
  "sidebar-content": "responsive-overrides.css: offset the desktop main area and use the mobile drawer below 1024px.",
  "sibling-layout": "responsive-overrides.css: use minmax(0, 1fr), wrapping, and horizontal table scrollers.",
  "badge-text": "responsive-overrides.css: allow long text to wrap and reserve independent badge space.",
};

test("Academy and Admin layouts have no overflow or unexpected overlap", async ({ page }) => {
  test.setTimeout(15 * 60 * 1000);
  const username = process.env.ADMIN_USERNAME;
  const password = process.env.ADMIN_PASSWORD;
  test.skip(!username || !password, "Set ADMIN_USERNAME and ADMIN_PASSWORD for the layout login.");
  fs.mkdirSync(screenshotDir, { recursive: true });

  await page.setViewportSize({ width: 1366, height: 900 });
  await page.goto(`${baseURL}/admin/login`, { waitUntil: "domcontentloaded" });
  await page.locator('input[name="username"]').fill(username);
  await page.locator('input[name="password"]').fill(password);
  await page.getByRole("button", { name: /sign in/i }).click();
  await expect(page).toHaveURL(/\/admin(?:\/)?$/);
  if (await page.getByRole("heading", { name: "Update your password" }).isVisible().catch(() => false)) {
    throw new Error("Complete the required first-login password change before running the layout audit.");
  }

  const overlapReport = [];
  for (const theme of themes) {
    for (const width of widths) {
      await page.setViewportSize({ width, height: 900 });
      await page.emulateMedia({ colorScheme: theme });
      for (const [pageName, route] of pages) {
        await page.goto(`${baseURL}${route}`, { waitUntil: "domcontentloaded" });
        await page.evaluate((activeTheme) => {
          document.documentElement.dataset.theme = activeTheme;
        }, theme);
        await page.waitForTimeout(100);

        if (route === "/admin" && width <= 1024) {
          await page.getByRole("button", { name: "Open navigation menu" }).click();
          await expect(page.locator("#admin-sidebar")).toBeVisible();
          await page.getByRole("button", { name: "Close navigation menu" }).click();
        }

        const issues = await page.evaluate(() => {
          const problems = [];
          const intersect = (first, second) => (
            Math.min(first.right, second.right) - Math.max(first.left, second.left) > 2
            && Math.min(first.bottom, second.bottom) - Math.max(first.top, second.top) > 2
          );
          if (document.documentElement.scrollWidth > window.innerWidth) {
            problems.push({
              selector: "html/body",
              kind: "horizontal-scroll",
              detail: `document width ${document.documentElement.scrollWidth}px > viewport ${window.innerWidth}px`,
            });
          }

          const topbar = document.querySelector(".topbar");
          const content = document.querySelector("main.content");
          if (topbar && content && intersect(topbar.getBoundingClientRect(), content.getBoundingClientRect())) {
            problems.push({ selector: ".topbar + main.content", kind: "topbar-content", detail: "sticky header intersects the first content box" });
          }

          const sidebar = document.querySelector(".sidebar");
          const mainArea = document.querySelector(".main-area");
          if (sidebar && mainArea && window.innerWidth > 1024) {
            const sidebarBox = sidebar.getBoundingClientRect();
            const mainBox = mainArea.getBoundingClientRect();
            if (sidebarBox.right > mainBox.left + 2) {
              problems.push({ selector: ".sidebar + .main-area", kind: "sidebar-content", detail: "main content begins beneath the desktop sidebar" });
            }
          }

          const groups = [
            ".stats-grid > *",
            ".dashboard-grid > *",
            ".detail-grid > *",
            ".academy-header > *",
            ".academy-course-grid > *",
            ".academy-lesson-list > *",
            ".access-pagination > *",
          ];
          for (const selector of groups) {
            const items = [...document.querySelectorAll(selector)]
              .filter((element) => element.getClientRects().length);
            for (let first = 0; first < items.length; first += 1) {
              for (let second = first + 1; second < items.length; second += 1) {
                if (intersect(items[first].getBoundingClientRect(), items[second].getBoundingClientRect())) {
                  problems.push({
                    selector,
                    kind: "sibling-layout",
                    detail: `siblings ${first + 1} and ${second + 1} intersect`,
                  });
                }
              }
            }
          }

          for (const badge of document.querySelectorAll(".access-network-badge, .severity")) {
            const previous = badge.previousElementSibling;
            const next = badge.nextElementSibling;
            const badgeBox = badge.getBoundingClientRect();
            const textOverlap = [...badge.parentNode.childNodes]
              .filter((node) => node.nodeType === Node.TEXT_NODE && node.textContent.trim())
              .some((node) => {
                const range = document.createRange();
                range.selectNodeContents(node);
                return [...range.getClientRects()].some((box) => intersect(box, badgeBox));
              });
            if (
              (previous && intersect(previous.getBoundingClientRect(), badgeBox))
              || (next && intersect(next.getBoundingClientRect(), badgeBox))
              || textOverlap
            ) {
              problems.push({
                selector: badge.className || badge.tagName.toLowerCase(),
                kind: "badge-text",
                detail: "adjacent text or badge boxes intersect",
              });
            }
          }
          return problems;
        });

        for (const issue of issues) {
          const report = {
            page: route,
            width,
            theme,
            selector: issue.selector,
            detail: issue.detail,
            fixApplied: fixBySelector[issue.kind],
          };
          overlapReport.push(report);
          console.error(`[layout-overlap] ${JSON.stringify(report)}`);
        }
        await page.screenshot({
          path: path.join(screenshotDir, `${pageName}-${width}-${theme}.png`),
          fullPage: true,
        });
      }
    }
  }
  if (!overlapReport.length) {
    console.log(`[layout] zero overlaps and no horizontal page scroll across ${pages.length} pages, ${widths.length} widths, and ${themes.length} themes.`);
  }
  expect(overlapReport, "Unexpected layout overlaps (see [layout-overlap] report lines)").toEqual([]);
});
