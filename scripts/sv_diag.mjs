import fs from 'node:fs'; import path from 'node:path'; import { fileURLToPath } from 'node:url';
const HERE = path.dirname(fileURLToPath(import.meta.url)); const ROOT = path.resolve(HERE, '..');
const PW = path.join(process.env.HOME, 'Desktop/Elasticon/shotkit/node_modules/playwright-core');
const { chromium } = await import(path.join(PW, 'index.mjs'));
const proj = JSON.parse(fs.readFileSync(path.join(ROOT, 'project.json'), 'utf8'));
const creds = JSON.parse(fs.readFileSync(proj.creds_file.replace(/^~/, process.env.HOME), 'utf8'));
const base = creds.KIBANA_URL.replace(/\/$/, '');
const browser = await chromium.launch({ channel: 'chrome', headless: true });
const ctx = await browser.newContext({ viewport: { width: 1600, height: 1000 }, extraHTTPHeaders: { Authorization: `ApiKey ${creds.API_KEY}`, 'kbn-xsrf': 'true' } });
const page = await ctx.newPage();
const errs = []; page.on('pageerror', (e) => errs.push('pageerror: ' + e.message.slice(0, 200)));
page.on('response', (r) => { if (r.status() >= 400 && !r.url().includes('telemetry')) errs.push(`${r.status()} ${r.url().replace(base, '').slice(0, 110)}`); });
for (const [name, u] of [['plain', `${base}/s/${proj.space}/app/security/alerts`], ['dashboards', `${base}/s/${proj.space}/app/dashboards`]]) {
  errs.length = 0;
  await page.goto(u, { waitUntil: 'load', timeout: 90000 }); await page.waitForTimeout(9000);
  const body = (await page.locator('body').innerText()).replace(/\s+/g, ' ');
  console.log(`== ${name}: ${body.includes('Unable to load page') ? 'ERROR PAGE' : 'ok'} | ${body.slice(0, 160)}`);
  console.log('   first problems:', errs.slice(0, 6).join(' || '));
}
await browser.close();
