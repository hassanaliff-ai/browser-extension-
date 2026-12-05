// A bounded opening animation, independent of API availability.
(() => {
  const overlay = document.getElementById('dashboard-intro');
  const workspace = document.getElementById('app');
  if (!overlay || !workspace) return;
  const media = window.matchMedia('(prefers-reduced-motion: reduce)');
  const previousInert = workspace.inert;
  let closed = false;
  let openingTimer;
  let preferenceObserver;
  const close = () => {
    if (closed) return;
    closed = true;
    clearTimeout(deadline);
    clearTimeout(openingTimer);
    preferenceObserver?.disconnect();
    media.removeEventListener('change', reduceMotion);
    const hadFocus = overlay.contains(document.activeElement);
    overlay.hidden = true;
    workspace.inert = previousInert;
    if (hadFocus) {
      const main = workspace.querySelector('#main');
      if (main) {
        main.setAttribute('tabindex', '-1');
        main.focus({preventScroll: true});
      }
    }
  };
  const reduceMotion = () => { if (media.matches) close(); };
  // Broken images or a slow/failed worker must never trap the user.
  let deadline = setTimeout(close, 3000);
  document.getElementById('intro-skip')?.addEventListener('click', close);
  overlay.querySelector('img')?.addEventListener('error', close);
  overlay.hidden = false;
  workspace.inert = true;
  media.addEventListener('change', reduceMotion);
  preferenceObserver = new MutationObserver(() => {
    if (document.documentElement.dataset.motion === 'off') close();
  });
  preferenceObserver.observe(document.documentElement, {attributes: true, attributeFilter: ['data-motion']});
  const configure = async (preferences = {}) => {
    if (closed) return;
    if (preferences.animations === false || media.matches ||
        document.documentElement.dataset.motion === 'off') {
      close();
      return;
    }
    try { await overlay.querySelector('img').decode(); } catch { close(); return; }
    if (closed) return;
    clearTimeout(deadline);
    overlay.dataset.introStarted = String(performance.now());
    overlay.classList.add('intro-moving');
    openingTimer = setTimeout(close, 5000);
  };
  if (globalThis.chrome?.storage?.local) {
    chrome.storage.local.get('preferences').then(result => configure(result.preferences), () => configure());
  } else {
    configure();
  }
})();
