import { defineConfig } from '@playwright/test';

// Opens every page the demo recording lists in the built demo, served by
// vite preview. DEMO_DIR is the demo build's directory; scripts/ci/demo.sh
// check sets it.
export default defineConfig({
  testDir: 'demo-check',
  forbidOnly: !!process.env.CI,
  timeout: 120_000,
  webServer: {
    command: `npx vite preview --outDir "${process.env.DEMO_DIR}" --base /edge-proxy/demo/ --port 4173 --strictPort`,
    url: 'http://localhost:4173/edge-proxy/demo/',
  },
  use: { baseURL: 'http://localhost:4173/edge-proxy/demo/', browserName: 'chromium' },
});
