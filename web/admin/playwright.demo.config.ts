import { defineConfig } from '@playwright/test';

// Opens every page the demo recording lists in the built demo, served by
// vite preview. DEMO_DIR is the demo build's directory; scripts/ci/demo.sh
// check sets it.
export default defineConfig({
  testDir: 'demo-check',
  forbidOnly: !!process.env.CI,
  timeout: 30_000,
  // The screenshot run's containers are removed about 10 seconds after it ends,
  // while this check runs, and Chromium drops its requests with
  // ERR_NETWORK_CHANGED when they go. A page the recording lacks fails every try.
  retries: 2,
  webServer: {
    command: `npx vite preview --outDir "${process.env.DEMO_DIR}" --base /edge-proxy/demo/ --port 4173 --strictPort`,
    url: 'http://localhost:4173/edge-proxy/demo/',
  },
  use: { baseURL: 'http://localhost:4173/edge-proxy/demo/', browserName: 'chromium' },
});
