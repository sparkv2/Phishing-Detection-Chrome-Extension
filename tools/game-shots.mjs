#!/usr/bin/env node
// Screenshots of Inbox Expedition for checking the design:  CHROME_PATH=... node tools/game-shots.mjs [outDir]
// Loads the extension into Chrome for Testing (like the browser tests) and captures the main screens, including an
// email question before and after answering (one red flag found, one harmless part clicked, the rest revealed).
import { writeFileSync, mkdirSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { launchChrome, sleep } from '../test/e2e/cdp.mjs';

const root = join(dirname(fileURLToPath(import.meta.url)), '..');
const out = process.argv[2] || join(root, 'dist', 'game-shots');
mkdirSync(out, { recursive: true });
const killer = setTimeout(() => { console.error('timed out'); process.exit(1); }, 120000);
const chrome = await launchChrome({ chromePath: process.env.CHROME_PATH, extensionDir: root, log: (m) => console.log('# ' + m) });
const errors = [];
chrome.conn.on((m) => { if (m.method === 'Runtime.exceptionThrown') errors.push(m.params.exceptionDetails.exception?.description || m.params.exceptionDetails.text); });
try {
  const p = await chrome.openExtensionPage('game/game.html');
  // Headless Chrome occasionally never delivers a frame for a capture: give each try 8 seconds, then retry.
  const shot = async (name, h = 820) => {
    for (let t = 0; t < 3; t++) {
      const png = await Promise.race([p.screenshot(1100, h), sleep(8000).then(() => null)]);
      if (png) { writeFileSync(join(out, name + '.png'), png); console.log('saved ' + name); return; }
      console.log('retrying ' + name);
    }
    console.log('could not capture ' + name);
  };
  const click = (text) => p.eval(`const b = [...document.querySelectorAll('button')].find((x) => x.textContent.includes(${JSON.stringify(text)}) && !x.disabled); if (b) b.click(); return !!b;`);
  await p.waitFor(`document.querySelector('button')`, 10000, 'title');
  await shot('1-title');
  await click('Start a new expedition'); await sleep(200);
  await shot('2-setup');
  await click('Hit the trail'); await sleep(300);
  await shot('3-trail');
  let shotEmail = false, shotMc = false;
  for (let turn = 0; turn < 120 && !(shotEmail && shotMc); turn++) {
    const kind = await p.eval(`const panel = document.querySelector('[data-qid]'); if (!panel || panel.querySelector('.feedback')) return null; return panel.querySelector('.mail') ? 'email' : 'mc';`);
    if (kind === 'email' && !shotEmail) {
      await p.eval(`document.querySelector('.mail').scrollIntoView(); return true;`); await sleep(150);
      await shot('4-email-question', 1000);
      // Hover a link if there is one, to show the "where it really goes" bar.
      await p.eval(`const l = document.querySelector('.spot-link'); if (l) l.dispatchEvent(new MouseEvent('mouseenter')); return true;`); await sleep(100);
      await shot('5-email-hover', 1000);
      // One right click, one harmless part, then "I'm done" so the missed flags are revealed.
      await p.eval(`const q = TW_Game.QUESTIONS.find((x) => x.id === document.querySelector('[data-qid]').dataset.qid);
        const flag = TW_Game.flagsOf(q)[0]; const fine = Object.keys(q.spots).find((k) => !q.spots[k].flag);
        document.querySelector('.spot[data-spot="' + flag + '"]').click(); document.querySelector('.spot[data-spot="' + fine + '"]').click(); return true;`);
      await click('I\'m done'); await sleep(400);
      await p.eval(`document.querySelector('.mail').scrollIntoView(); return true;`); await sleep(150);
      await shot('6-email-answered', 1400);
      shotEmail = true;
      await click('Continue') || await click('See what happened');
      continue;
    }
    if (kind === 'mc') {
      if (!shotMc) { await shot('7-multiple-choice'); shotMc = true; }
      await p.eval(`document.querySelector('.choice').click(); return true;`);
      await click('Continue') || await click('See what happened');
      continue;
    }
    if (kind === 'email') { await click('I\'m done'); await click('Continue') || await click('See what happened'); continue; }
    if (await p.eval(`return /Secure Harbor!|Expedition over/.test(document.getElementById('app').textContent);`)) { await click('Play again'); await click('Hit the trail'); continue; }
    if (!(await click('Continue on the trail'))) await click('Leave the store');
  }
} catch (e) { console.error('error:', e.message); }
console.log('page errors:', JSON.stringify(errors.slice(0, 5)));
clearTimeout(killer);
await chrome.close();
