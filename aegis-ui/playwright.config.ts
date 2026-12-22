import { defineConfig } from "@playwright/test";

export default defineConfig({
  testDir: "tests",
  forbidOnly: !!process.env.CI,
  use: {
    baseURL: "http://localhost:4173",
    launchOptions: { executablePath: process.env.CHROMIUM || undefined },
  },
  webServer: {
    command: "node_modules/.bin/vite preview --port 4173 --strictPort",
    url: "http://localhost:4173",
  },
});
