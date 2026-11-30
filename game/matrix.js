// Inbox Expedition: a faint background of falling green 1s and 0s, drawn on a canvas behind the game.
// Kept dim so the panels stay easy to read. It pauses while the tab is hidden, runs at about 20 frames a second,
// and shows a still field of digits for people who ask their system for reduced motion.
(function () {
  'use strict';
  const canvas = document.createElement('canvas');
  canvas.id = 'matrix';
  canvas.setAttribute('aria-hidden', 'true');
  document.body.prepend(canvas);
  const ctx = canvas.getContext('2d');
  const STEP = 18;                // px between columns and between rows of digits
  const BG = '11, 18, 16';        // the game's background colour (--bg #0b1210), for the fading trail
  const still = window.matchMedia && window.matchMedia('(prefers-reduced-motion: reduce)').matches;
  let w = 0, h = 0, drops = [], timer = null;

  function resize() {
    const dpr = Math.min(window.devicePixelRatio || 1, 2);
    w = window.innerWidth; h = window.innerHeight;
    canvas.width = Math.round(w * dpr); canvas.height = Math.round(h * dpr);
    canvas.style.width = w + 'px'; canvas.style.height = h + 'px';
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    ctx.font = `bold ${STEP - 4}px "Cascadia Mono", Consolas, "Courier New", monospace`;
    ctx.textBaseline = 'top';
    const cols = Math.ceil(w / STEP);
    // Columns start at random heights, some already on screen, so the page is covered from the first moment.
    drops = Array.from({ length: cols }, (_, i) => drops[i] != null ? drops[i] : Math.floor((Math.random() * 2 - 1) * h / STEP));
    ctx.fillStyle = `rgb(${BG})`; ctx.fillRect(0, 0, w, h);
    if (still) drawStill();
    else for (let k = 0; k < 30; k++) frame(); // build up the trails before the first paint
  }
  const digit = () => (Math.random() < 0.5 ? '0' : '1');

  // Reduced motion: one quiet, unmoving field of digits.
  function drawStill() {
    for (let x = 0; x < w; x += STEP) for (let y = 0; y < h; y += STEP) {
      if (Math.random() < 0.35) { ctx.fillStyle = `rgba(91, 224, 138, ${0.04 + Math.random() * 0.08})`; ctx.fillText(digit(), x, y); }
    }
  }

  function frame() {
    ctx.fillStyle = `rgba(${BG}, 0.12)`; // fade what was drawn before, leaving short trails
    ctx.fillRect(0, 0, w, h);
    for (let i = 0; i < drops.length; i++) {
      const y = drops[i] * STEP;
      if (y >= 0) {
        ctx.fillStyle = 'rgba(160, 255, 190, 0.22)'; // the leading digit is a little brighter
        ctx.fillText(digit(), i * STEP, y);
        ctx.fillStyle = 'rgba(91, 224, 138, 0.10)';
        ctx.fillText(digit(), i * STEP, y - STEP);
      }
      drops[i] += 1;
      if (y > h && Math.random() > 0.975) drops[i] = Math.floor(Math.random() * -20);
    }
  }
  function start() { if (!still && !timer) timer = setInterval(frame, 50); }
  function stop() { clearInterval(timer); timer = null; }

  window.addEventListener('resize', resize);
  document.addEventListener('visibilitychange', () => (document.hidden ? stop() : start()));
  resize();
  start();
})();
