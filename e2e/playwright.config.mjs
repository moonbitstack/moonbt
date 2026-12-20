import { defineConfig } from "@playwright/test";

export default defineConfig({
  testDir: ".",
  testMatch: "*.spec.mjs",
  workers: 1,
  timeout: 120_000,
  retries: 0,
  use: {
    headless: true,
    viewport: { width: 1440, height: 1100 },
    channel: process.env.CI ? undefined : "chrome",
  },
});
