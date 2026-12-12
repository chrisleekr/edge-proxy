import { mkdirSync, writeFileSync } from 'node:fs';
import { expect, type Locator, test } from '@playwright/test';
import { key, type Recording } from '../src/demo/key';
import { normalize } from './normalize';

// Records what admin answers on every page the sidebar opens, for the docs demo to replay. It runs against the screenshots' seeded admin at the same frozen clock.
test('demo recording', async ({ page }) => {
  // About a second a page, for every page the crawl reaches.
  test.setTimeout(15 * 60_000);
  const time = process.env.SHOT_TIME!;
  await page.clock.setFixedTime(new Date(time));
  await page.goto('/');
  await page.getByLabel('Username').fill(process.env.SHOT_USER!);
  await page.getByLabel('Password').fill(process.env.SHOT_PASSWORD!);
  await page.getByRole('button', { name: 'Sign in' }).click();
  await expect(page.getByRole('heading', { name: 'Dashboard', exact: true })).toBeVisible();

  const responses: Recording['responses'] = {};
  const dropped = new Map<string, string>();
  await page.route('**/api/**', async (route) => {
    const req = route.request();
    const u = new URL(req.url());
    const k = key(req.method(), u.pathname + u.search, req.postData());
    // A navigation can cancel a polling request mid-read, and an unhandled error would leave the request open so the page never goes idle.
    try {
      const res = await route.fetch();
      const body = normalize(req.url(), await res.text());
      responses[k] = { status: res.status(), type: res.headers()['content-type'] ?? 'application/json', body };
      const headers = res.headers();
      delete headers['content-length'];
      await route.fulfill({ response: res, headers, body });
    } catch (e) {
      // Another visit may still record it; one never recorded fails the run below.
      dropped.set(k, String(e));
      await route.abort().catch(() => {});
    }
  });

  const hrefs = (links: Locator) => links.evaluateAll((as) => as.map((a) => a.getAttribute('href')!));
  // Every page reachable by in-app links, so no link in the demo opens a page it lacks. A #card fragment is the same page.
  const seen = new Set<string>();
  const queue: string[] = [];
  const add = (p: string) => {
    const bare = p.split('#')[0]!;
    if (seen.has(bare)) return;
    seen.add(bare);
    queue.push(bare);
  };
  const crawl = async () => {
    for (let path; (path = queue.shift()) !== undefined; ) {
      await page.goto(path);
      await page.waitForLoadState('networkidle');
      // The demo's links never carry the page's range on, so a link here that only inherited it is crawled without it.
      const range = new URL(path, 'http://x').searchParams.get('range');
      for (const p of await hrefs(page.locator('a[href^="/"]'))) {
        const u = new URL(p, 'http://x');
        if (range && u.searchParams.get('range') === range) u.searchParams.delete('range');
        add(u.pathname + u.search + u.hash);
      }
    }
  };
  add('/');
  await crawl();
  // Buttons, not links, open these pages, so the crawl above cannot find them. A new button that navigates needs its page added here.
  const phases = new Set([...seen].flatMap((p) => p.match(/^\/rules\/([a-z_]+)\/./)?.[1] ?? []));
  for (const p of [...seen]) {
    const route = p.match(/^\/routes\/(\d+)$/)?.[1];
    if (route) for (const ph of phases) add(`/rules/${ph}/?route=${route}`);
    const v = Number(p.match(/^\/versions\/(\d+)$/)?.[1]);
    if (v > 1) add(`/versions/compare?a=${v - 1}&b=${v}`);
  }
  for (const ph of phases) add(`/rules/${ph}/`);
  // The sidebar's host links are crawled; the Add buttons on a host's page open these.
  for (const p of [...seen]) {
    const host = p.match(/^\/rules\?host=(.+)$/)?.[1];
    if (host) for (const ph of phases) add(`/rules/${ph}/?host=${host}`);
  }
  add('/versions/compare');
  add('/value-lists/_new');
  await crawl();
  // A dropped answer would only show as an error in the demo, so the recording fails here instead.
  expect([...dropped].filter(([k]) => !(k in responses))).toEqual([]);
  // A failing admin, such as one whose database ran out of disk, would otherwise be recorded as the demo's data.
  expect(Object.entries(responses).flatMap(([k, r]) => (r.status >= 500 ? [`${k}: ${r.status}`] : []))).toEqual([]);

  const sorted = Object.fromEntries(Object.entries(responses).sort(([a], [b]) => a.localeCompare(b)));
  const recording: Recording = { time, pages: [...seen], responses: sorted };
  mkdirSync('demo-data', { recursive: true });
  writeFileSync('demo-data/api.json', JSON.stringify(recording));
});
