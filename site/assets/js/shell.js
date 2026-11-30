// Page-wide behaviour for every page: marks the current nav item and adds
// glossary pop-ups to hand-written pages. Load with
//   <script type="module" src="/assets/js/shell.js"></script>
// Home and CVE pages import it through their own entry modules.

import { loadGlossary, enhanceStatic } from './glossary.js';

const NAV = [
  [/^\/learn\//, '/learn/'],
  [/^\/agents\//, '/agents/'],
  [/^\/(cve\/.*)?$/, '/#cves'],
];

export function markCurrentNav(path = location.pathname) {
  const nav = document.querySelector('.site-nav');
  if (!nav || nav.querySelector('[aria-current]')) return;
  const hit = NAV.find(([re]) => re.test(path));
  if (!hit) return;
  const link = nav.querySelector(`a[href="${hit[1]}"]`);
  if (link) link.setAttribute('aria-current', path === '/' || path.startsWith('/cve/') ? 'true' : 'page');
}

function init() {
  markCurrentNav();
  // Pages rendered by JS (home list, CVE page) run their own glossary pass.
  if (document.querySelector('main[data-cve-id], main [data-app]')) return;
  if (!document.querySelector('main .prose, main [data-autolink], main a[data-term]')) return;
  loadGlossary().then(() => enhanceStatic()).catch(() => { /* links still work as plain links */ });
}

if (typeof document !== 'undefined' && !globalThis.__itfShell) {
  globalThis.__itfShell = true;
  if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', init);
  else init();
}
