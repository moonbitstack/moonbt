import fs from "node:fs";
import path from "node:path";
import { execFileSync } from "node:child_process";
import { fileURLToPath } from "node:url";
import { expect, test } from "@playwright/test";

const HERE = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(HERE, "..");
const DOCS = path.join(ROOT, "docs");
const ENGINE = path.join(DOCS, "engine", "moonbt.js");
const ORIGIN = "http://moonstack.local";

const MIME = {
  ".html": "text/html; charset=utf-8",
  ".js": "text/javascript; charset=utf-8",
  ".mjs": "text/javascript; charset=utf-8",
  ".css": "text/css; charset=utf-8",
  ".svg": "image/svg+xml",
  ".json": "application/json; charset=utf-8",
  ".woff2": "font/woff2",
  ".png": "image/png",
};

function ensureEngine() {
  if (fs.existsSync(ENGINE) && fs.statSync(ENGINE).size > 0) return;
  execFileSync("moon", ["build", "--target", "js", "--release", "src/examples/browser"], {
    cwd: ROOT,
    stdio: "inherit",
  });
  fs.mkdirSync(path.dirname(ENGINE), { recursive: true });
  fs.copyFileSync(
    path.join(ROOT, "_build", "js", "release", "build", "examples", "browser", "browser.js"),
    ENGINE
  );
}

async function mountSite(page) {
  await page.route(`${ORIGIN}/**`, async (route) => {
    const u = new URL(route.request().url());
    let rel = decodeURIComponent(u.pathname);
    if (rel === "/") rel = "/index.html";
    const full = path.resolve(DOCS, "." + rel);
    if (!full.startsWith(DOCS) || !fs.existsSync(full) || fs.statSync(full).isDirectory()) {
      await route.fulfill({ status: 404, body: "Not found" });
      return;
    }
    const ext = path.extname(full).toLowerCase();
    await route.fulfill({
      status: 200,
      contentType: MIME[ext] || "application/octet-stream",
      body: fs.readFileSync(full),
    });
  });
}

function watchErrors(page) {
  const errors = [];
  page.on("pageerror", (e) => errors.push(`pageerror: ${e.message}`));
  page.on("console", (m) => {
    if (m.type() === "error") errors.push(`console.error: ${m.text()}`);
  });
  return errors;
}

test("archive desk: system day/night, tray, flipping cards and easter-egg entry", async ({ page }) => {
  ensureEngine();
  await mountSite(page);
  const errors = watchErrors(page);

  /* initial Day/Night comes from the system preference, with no clock or schedule */
  await page.emulateMedia({ colorScheme: "light" });
  await page.goto(`${ORIGIN}/index.html`);
  await expect(page.locator("html")).toHaveAttribute("data-theme", "light");
  await page.locator('.mode-switch button[data-mode="dark"]').click();
  await expect(page.locator("html")).toHaveAttribute("data-theme", "dark");
  await expect(page.locator('.mode-switch button[data-mode="dark"]')).toHaveClass(/on/);
  await page.locator('.mode-switch button[data-mode="light"]').click();
  await expect(page.locator("html")).toHaveAttribute("data-theme", "light");

  await page.emulateMedia({ colorScheme: "dark" });
  await page.reload();
  await expect(page.locator("html")).toHaveAttribute("data-theme", "dark");

  /* exactly four tabs, no language switch, no timezone select */
  await expect(page.locator("header nav a")).toHaveCount(4);
  await expect(page.locator("header select")).toHaveCount(0);
  await expect(page.locator("#lang-btn")).toHaveCount(0);
  await expect(page.locator('#tz-select')).toHaveCount(0);

  /* five tray compartments, brass plate reacts to hover and click */
  const cells = page.locator("#tray-cells .cell");
  await expect(cells).toHaveCount(5);
  await expect(page.locator("#tray-cap")).toContainText("hover a compartment");
  await cells.nth(2).hover();
  await expect(page.locator("#tray-cap")).toContainText("DHT");
  await cells.nth(4).click();
  await expect(page.locator("#tray-cap")).toContainText("PEX");

  /* five index cards flip and expose their live instrument links */
  const cards = page.locator(".icard");
  await expect(cards).toHaveCount(5);
  const first = cards.first();
  await first.click();
  await expect(first).toHaveClass(/flipped/);
  await expect(first.locator("a.b-demo")).toHaveAttribute("href", "showcase.html#demo-bencode");
  await first.locator("a.b-demo").click();
  await page.waitForURL("**/showcase.html#demo-bencode");

  /* easter egg stays low-key in the footer, not in the main tabs */
  await page.goto(`${ORIGIN}/index.html`);
  await expect(page.locator('header nav a[href="clock.html"]')).toHaveCount(0);
  await expect(page.locator('.col-links a.egg[href="clock.html"]')).toHaveCount(1);

  /* mobile layout does not scroll sideways */
  await page.setViewportSize({ width: 390, height: 844 });
  await page.reload();
  const overflow = await page.evaluate(() => document.documentElement.scrollWidth > window.innerWidth + 1);
  expect(overflow).toBe(false);

  expect(errors).toEqual([]);
});

test("workbench: five instruments run the compiled MoonBit engine", async ({ page }) => {
  ensureEngine();
  await mountSite(page);
  const errors = watchErrors(page);

  await page.goto(`${ORIGIN}/showcase.html`);
  await expect(page.locator("#engine-state")).toContainText("Engine ready", { timeout: 10000 });
  await expect(page.locator("#workbench > section")).toHaveCount(5);

  await expect(page.locator("#out-bencode")).toContainText('"canonical": "d3:bar4:spam3:fooi42ee"');
  await expect(page.locator("#out-meta")).toContainText('"info_hash"');
  await expect(page.locator("#out-meta")).toContainText('"merkle_root"');
  await expect(page.locator("#out-dht")).toContainText('"bep42_valid": true');
  await expect(page.locator("#out-dht")).toContainText('"prefix6": "5fbfb9"');
  await expect(page.locator("#out-wire")).toContainText('"utp_state": "Connected"');
  await expect(page.locator("#out-wire")).toContainText('"handshake_len": 68');
  await expect(page.locator("#out-pex")).toContainText('"pex_roundtrip": true');
  await expect(page.locator("#out-pex")).toContainText('"rarest_piece": 3');

  /* buttons are live: a second BEP-42 vector from the official table */
  await page.locator("#dht-ip").fill("21.75.31.124");
  await page.locator("#dht-rand").fill("86");
  await page.locator("#run-dht").click();
  await expect(page.locator("#out-dht")).toContainText('"prefix6": "5a3ce');
  await expect(page.locator("#out-dht")).toContainText('"bep42_valid": true');

  await page.setViewportSize({ width: 390, height: 844 });
  const overflow = await page.evaluate(() => document.documentElement.scrollWidth > window.innerWidth + 1);
  expect(overflow).toBe(false);

  expect(errors).toEqual([]);
});

test("field guide, generated catalogue and Seed Clock easter egg", async ({ page }) => {
  ensureEngine();
  await mountSite(page);
  const errors = watchErrors(page);

  await page.goto(`${ORIGIN}/guide.html`);
  await expect(page.locator('pre[data-lang="mbt"]')).toHaveCount(7);
  await expect(page.locator(".doc-index-card > a")).toHaveCount(8);

  await page.goto(`${ORIGIN}/api.html`);
  expect(await page.locator(".api-pkg").count()).toBeGreaterThan(0);
  await expect(page.locator("#pkg-bencode")).toBeVisible();

  await page.goto(`${ORIGIN}/clock.html`);
  await expect(page.locator("html")).toHaveAttribute("data-theme", /light|dark/);
  await expect(page.locator("#sectors .sector")).toHaveCount(5);
  await page.locator('#bands .band[data-i="2"]').click();
  await expect(page.locator("#dc-name")).toHaveText("Mainline DHT");
  await expect(page.locator("#dc-no")).toHaveText("03");
  await page.locator('.mode-switch button[data-mode="dark"]').click();
  await expect(page.locator("html")).toHaveAttribute("data-theme", "dark");
  await page.locator("a.back-link").click();
  await page.waitForURL("**/index.html");

  expect(errors).toEqual([]);
});
