#!/usr/bin/env node
// Opens the demo inbox (demo/demo-inbox.html) in Chrome for Testing with Tripwire loaded, opens every email and
// prints the colour of each row and banner. Use it after editing the demo inbox:  CHROME_PATH=... node tools/demo-check.mjs
import { readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { launchChrome, sleep } from '../test/e2e/cdp.mjs';

const root = join(dirname(fileURLToPath(import.meta.url)), '..');
const html = readFileSync(join(root, 'demo', 'demo-inbox.html'), 'utf8');
const killer = setTimeout(() => { console.error('timed out'); process.exit(1); }, 120000);
const chrome = await launchChrome({ chromePath: process.env.CHROME_PATH, extensionDir: root });
// Served at a webmail address Tripwire runs on, the same way the store screenshots are made.
const page = await chrome.openPage('https://mail.zoho.com/', (url) => (new URL(url).pathname === '/' ? { body: html } : null), ['mail.zoho.com']);
await page.waitFor(`document.querySelectorAll('[role=option]').length > 0`, 15000, 'inbox rows');
await sleep(2500);
const n = await page.eval(`return document.querySelectorAll('[role=option]').length;`);
const rows = [];
for (let i = 0; i < n; i++) {
  await page.eval(`document.querySelectorAll('[role=option]')[${i}].click(); return true;`);
  let banner = null;
  for (let k = 0; k < 30 && !banner; k++) {
    await sleep(200);
    banner = await page.eval(`const h = document.querySelector('.pg-banner-host'); if (!h || !h.shadowRoot) return null;
      const c = h.shadowRoot.querySelector('.card'); return c ? { level: [...c.classList].find((x) => x !== 'card' && x !== 'collapsed'), title: c.querySelector('.title').textContent, score: c.querySelector('.num').textContent } : null;`);
  }
  await sleep(600); // the slow checks may redraw it
  banner = await page.eval(`const c = document.querySelector('.pg-banner-host').shadowRoot.querySelector('.card'); return { level: [...c.classList].find((x) => x !== 'card' && x !== 'collapsed'), title: c.querySelector('.title').textContent, score: c.querySelector('.num').textContent };`);
  const row = await page.eval(`const r = document.querySelectorAll('[role=option]')[${i}]; return { name: r.querySelector('.sender').textContent, level: r.dataset.pgLevel || 'none' };`);
  rows.push({ ...row, banner });
}
for (const r of rows) console.log(`${r.name.padEnd(24)} row ${String(r.level).padEnd(11)} banner ${r.banner.level.padEnd(11)} ${r.banner.score.padStart(3)}  ${r.banner.title}`);
clearTimeout(killer);
await chrome.close();
