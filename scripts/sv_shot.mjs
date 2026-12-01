#!/usr/bin/env node
// Open the Session View tab of a Shirudo alert in the Kibana UI and screenshot each step (docs/img/*.png).
//   node scripts/sv_shot.mjs "<rule name>"
// Auth: the project API key from the creds file named in project.json, sent as an Authorization header; never printed.
// Browser: system Chrome via playwright-core (override with PLAYWRIGHT_CORE=/path/to/playwright-core).
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const HERE = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(HERE, '..');
const OUT = path.join(ROOT, 'docs', 'img');
const PW = process.env.PLAYWRIGHT_CORE || path.join(process.env.HOME, 'Desktop/Elasticon/shotkit/node_modules/playwright-core');
const { chromium } = await import(path.join(PW, 'index.mjs'));
const proj = JSON.parse(fs.readFileSync(path.join(ROOT, 'project.json'), 'utf8'));
const credsPath = (proj.creds_file || '').replace(/^~/, process.env.HOME);
const creds = JSON.parse(fs.readFileSync(credsPath, 'utf8'));
const space = proj.space;
const rule = process.argv[2] || 'Command line targets the cloud metadata service';
const host = process.argv[3] || '';
const tag = process.argv[4] || 'sv';
fs.mkdirSync(OUT, { recursive: true });
const log = (m) => console.log(m);

const browser = await chromium.launch({ channel: 'chrome', headless: true });
const ctx = await browser.newContext({
  viewport: { width: 1600, height: 1000 }, deviceScaleFactor: 1.5, colorScheme: 'light',
  extraHTTPHeaders: { Authorization: `ApiKey ${creds.API_KEY}`, 'kbn-xsrf': 'true' },
});
const page = await ctx.newPage();
const kql = `kibana.alert.rule.name : "Shirudo · ${rule}"` + (host ? ` and host.name : "${host}"` : '');
const url = `${creds.KIBANA_URL.replace(/\/$/, '')}/s/${space}/app/security/alerts`;
await page.goto(url, { waitUntil: 'load', timeout: 90000 });
await page.waitForTimeout(9000);
for (const sel of ['[data-test-subj="toastCloseButton"]', '[data-test-subj="skipTourButton"]', 'button:has-text("Dismiss")']) {
  await page.locator(sel).first().click({ timeout: 1500 }).catch(() => {});
}
// widen the time range and filter to the rule through the KQL bar
const q = page.getByPlaceholder('Filter your data using KQL syntax').first();
await q.click({ timeout: 20000 }).catch((e) => log('  no query bar: ' + e.message.split('\n')[0]));
await q.fill(kql).catch(() => {});
await page.keyboard.press('Enter');
await page.waitForTimeout(6000);
await page.screenshot({ path: path.join(OUT, `${tag}-1-alerts.png`) });
log('step 1: alerts page captured, title: ' + (await page.title()));
// the terminal icon in the row actions opens Session View; it only appears on alerts that carry process.entry_leader.*
const sel = ['[data-test-subj="session-view-button"]', '[data-test-subj="openSessionViewButton"]', 'button[aria-label*="ession" i]', '[data-test-subj*="session" i]'];
let opened = false;
for (const c of sel) {
  const el = page.locator(c).first();
  if (await el.count()) { await el.click({ timeout: 8000 }).then(() => { opened = true; log('  clicked ' + c); }).catch((e) => log('  ' + c + ': ' + e.message.split('\n')[0])); if (opened) break; }
}
await page.waitForTimeout(12000);
await page.screenshot({ path: path.join(OUT, `${tag}-3-session-view.png`) });
const text = (await page.locator('body').innerText()).slice(0, 8000);
const marks = ['sshd', 'bash', 'sudo', 'curl', 'Session View', '169.254.169.254', 'shirudo-replay'].filter((m) => text.includes(m));
log('opened=' + opened + ' | words present on the page: ' + marks.join(', '));
await browser.close();
