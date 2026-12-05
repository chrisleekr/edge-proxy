import { readFileSync } from 'node:fs';
import { expect, test } from '@playwright/test';
import type { Recording } from '../src/demo/key';

const origin = 'http://localhost:4173';
const { pages } = JSON.parse(readFileSync('demo-data/api.json', 'utf8')) as Recording;

// A link to a page the recording lacks would open an error for a visitor. The fragment only picks a card on the page.
const bare = (p: string) => p.split('#')[0]!;
const recorded = new Set(pages.map(bare));

// A page whose read the recording lacks, or that reaches outside the demo, would only fail for a visitor, so the build fails first.
// One test per page keeps the time budget per page as the recording grows, and names the page that failed.
for (const path of pages) {
  test(`${path} opens from the recording alone`, async ({ page }) => {
    const problems: string[] = [];
    page.on('console', (m) => m.type() === 'error' && problems.push(`console: ${m.text()}`));
    page.on('pageerror', (e) => problems.push(`pageerror: ${e.message}`));
    page.on('request', (r) => new URL(r.url()).origin !== origin && problems.push(`off-origin: ${r.url()}`));

    // The answers never touch the network, so networkidle does not mean the page has rendered; the heading and no Loading… do.
    await page.goto(`#${path}`);
    await expect(page.locator('h1').first()).toBeVisible();
    await expect(page.getByRole('status').filter({ hasText: 'Loading…' })).toHaveCount(0);
    const links = await page.locator('a[href^="#/"]').evaluateAll((as) => as.map((a) => a.getAttribute('href')!.slice(1)));
    for (const l of new Set(links)) if (!recorded.has(bare(l))) problems.push(`unrecorded link on ${path}: ${l}`);
    expect(problems).toEqual([]);
  });
}
