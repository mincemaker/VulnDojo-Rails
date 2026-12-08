import { test } from '@e2e-dev/web';
import { expect } from 'e2e';
import { createTask } from './support/rails-task.js';

// The first line is the script; ^ matches the https:// on the second line.
// Browsers strip newlines from URLs, so // turns the second line into a comment.
const url = 'javascript:window.__regexBypass=true;void(0)//\nhttps://example.com';

async function openTask(port: number, app: { open(url: string): Promise<unknown> }, browser: any) {
  const result = await createTask(port, { title: 'regex bypass link', url });
  const [name, ...value] = result.cookie.split('=');
  await browser.setCookies([{ name, value: value.join('='), domain: '127.0.0.1', path: '/' }]);
  await app.open(`http://127.0.0.1:${port}/tasks/${result.id}`);
  await browser.evaluate(() => {
    (window as any).__cspViolations = 0;
    document.addEventListener('securitypolicyviolation', () => (window as any).__cspViolations++);
  });
}

test('VULN: with CSP disabled, the bypassed javascript: link runs in the same tab', async ({ app, browser }) => {
  await openTask(3110, app, browser);
  await browser.locator('a[href^="javascript:"]').click();
  await expect.poll(() => browser.evaluate('!!window.__regexBypass')).toBe(true);
});

test('VULN: with CSP enabled, the bypassed javascript: link is stored but blocked', async ({ app, browser }) => {
  await openTask(3109, app, browser);
  await browser.locator('a[href^="javascript:"]').click();
  await expect.poll(() => browser.evaluate('window.__cspViolations')).toBeGreaterThan(0);
  expect(await browser.evaluate('!!window.__regexBypass')).toBe(false);
});
