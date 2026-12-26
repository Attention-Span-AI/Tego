// SPDX-License-Identifier: AGPL-3.0-only
// A button that pauses and resumes the page's live updates (WCAG 2.2.2). It is made here, so a page with no script, which
// updates nothing, has none. While paused the lists, rows and counts stay as they are; the request banner and the
// waiting count do not (live.js keeps them), and the changes that came are shown when the updates resume.
(function () {
  'use strict';
  var L = window.tegoLive;
  if (!L || !document.body.dataset.sig) return;
  var anchor = document.querySelector('.top-right') || document.querySelector('.topbar');
  if (!anchor) return;
  var ctl = document.createElement('div'), btn = document.createElement('button'), what = document.createElement('span'), state = document.createElement('span');
  ctl.className = 'live-ctl';
  btn.type = 'button';
  btn.className = 'btn live-pause';
  state.className = 'live-state';
  btn.append(what, state);
  ctl.appendChild(btn);
  function show() {
    var p = !!L.paused;
    what.textContent = p ? 'Resume updates' : 'Pause updates';
    // The name says what the button will do, so it is not also aria-pressed: a pressed "Pause updates" would say two things.
    btn.setAttribute('aria-label', p ? 'Resume updates' : 'Pause updates');
    state.textContent = p ? 'Updates paused' : '';
    if (p && L.missed) { var more = document.createElement('span'); more.className = 'lp-more'; more.textContent = ' · new activity waiting'; state.appendChild(more); }
    if (p) document.body.setAttribute('data-paused', ''); else document.body.removeAttribute('data-paused');
  }
  btn.addEventListener('click', function () {
    L.paused = !L.paused;
    if (!L.paused) { L.missed = false; show(); L.resume(); } else show();
  });
  document.addEventListener('tego:missed', show);
  show();
  if (anchor.classList.contains('top-right')) anchor.after(ctl); else anchor.appendChild(ctl);
})();
