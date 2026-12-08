import { test } from '@e2e-dev/web';
import { expect } from 'e2e';
import { createTask } from './support/rails-task.js';

// The hint's payload, with alert(1) swapped for a flag the test can read.
const q = '<script>window.__xss=true</script>';

async function search(port: number, app: { open(url: string): Promise<unknown> }, browser: any) {
  const { cookie } = await createTask(port, { title: 'reflected xss' });
  const [name, ...value] = cookie.split('=');
  await browser.setCookies([{ name, value: value.join('='), domain: '127.0.0.1', path: '/' }]);
  await app.open(`http://127.0.0.1:${port}/tasks?q=${encodeURIComponent(q)}`);
}

const reflected = (browser: any) =>
  browser.evaluate(() => [...document.scripts].some(s => s.text.includes('__xss')));

test('VULN: with CSP disabled, the reflected script runs', async ({ app, browser }) => {
  await search(3112, app, browser);
  await expect.poll(() => browser.evaluate('!!window.__xss')).toBe(true);
});

test('VULN: with CSP enabled, the reflected script is in the DOM but blocked', async ({ app, browser }) => {
  await search(3111, app, browser);
  expect(await reflected(browser)).toBe(true);
  // An inline script runs while the page parses, so after load the flag is final.
  expect(await browser.evaluate('!!window.__xss')).toBe(false);
});
