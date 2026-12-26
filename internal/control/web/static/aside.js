/* SPDX-License-Identifier: AGPL-3.0-only */
/* A link to a place inside the line page's sticky aside (Never allow's #act-check) scrolls the window as well as the
   aside, which moves the facts column down with it (the window went from 188 to 335 px). Here the window
   stays where the panel's own top (#act) puts it, and only the aside scrolls to the place. Without this script the
   browser's own scroll stands: the place is still in view, the facts column is further down. */
(() => {
  'use strict';
  function place() {
    const id = decodeURIComponent(location.hash.slice(1));
    const target = id && document.getElementById(id);
    const aside = target && target.closest('.ev-side');
    if (!aside || getComputedStyle(aside).position !== 'sticky') return;
    const top = document.getElementById('act');
    if (!top || top === target) return; // #act is the panel's own top: the browser's landing stands
    // The browser's own scroll to the fragment has moved the window and the aside's content; the same landing as #act's is
    // reached from the top, since a sticky aside's place depends on where the window is.
    window.scrollTo(0, 0);
    aside.scrollTop = 0;
    top.scrollIntoView({ block: 'start' });
    const y = window.scrollY, t = target.getBoundingClientRect(), a = aside.getBoundingClientRect();
    aside.scrollTop += t.top - Math.max(a.top, 0);
    window.scrollTo(0, y); // moving the aside's own scroll can scroll the window with it
  }
  // The browser scrolls to the fragment when the page has loaded, and again when the layout settles; this runs after each,
  // and stops at the first scroll by the person (wheel, keys, touch).
  let moved = false;
  const stop = () => { moved = true; };
  for (const ev of ['wheel', 'keydown', 'touchstart', 'mousedown']) window.addEventListener(ev, stop, { once: true, passive: true });
  const run = () => { if (!moved) place(); };
  const start = () => { setTimeout(run, 0); setTimeout(run, 150); };
  if (document.readyState === 'complete') start();
  else window.addEventListener('load', start);
})();
