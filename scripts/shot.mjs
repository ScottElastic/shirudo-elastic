#!/usr/bin/env node
// Screenshot any Kibana path of the project space with system Chrome (API key header from the creds file; never printed).
//   node shot.mjs "/app/dashboards#/view/<id>" docs/img/name.png [wait_ms]      SHOT_H=2800 for a tall page
import fs from 'node:fs'; import path from 'node:path'; import { fileURLToPath } from 'node:url';
const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const PW = process.env.PLAYWRIGHT_CORE || path.join(process.env.HOME, 'Desktop/Elasticon/shotkit/node_modules/playwright-core');
const { chromium } = await import(path.join(PW, 'index.mjs'));
const proj = JSON.parse(fs.readFileSync(path.join(ROOT, 'project.json'), 'utf8'));
const creds = JSON.parse(fs.readFileSync(proj.creds_file.replace(/^~/, process.env.HOME), 'utf8'));
const [, , rel, out, wait] = process.argv;
const browser = await chromium.launch({ channel: 'chrome', headless: true });
const ctx = await browser.newContext({ viewport: { width: 1700, height: Number(process.env.SHOT_H || 1500) }, deviceScaleFactor: 1, extraHTTPHeaders: { Authorization: `ApiKey ${creds.API_KEY}`, 'kbn-xsrf': 'true' } });
const page = await ctx.newPage();
await page.goto(`${creds.KIBANA_URL.replace(/\/$/, '')}/s/${proj.space}${rel}`, { waitUntil: 'load', timeout: 90000 });
await page.waitForTimeout(Number(wait || 15000));
for (const sel of ['[data-test-subj="toastCloseButton"]', '[data-test-subj="skipTourButton"]']) await page.locator(sel).first().click({ timeout: 1000 }).catch(() => {});
fs.mkdirSync(path.dirname(path.join(ROOT, out)), { recursive: true });
await page.screenshot({ path: path.join(ROOT, out), fullPage: false });
console.log('saved', out, '| title:', await page.title());
await browser.close();
