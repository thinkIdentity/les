(() => {
'use strict';
// LES report script. It never fetches, stores or sends anything: the page's
// Content-Security-Policy blocks all network access and allows only this
// script (by hash). The report is fully readable without it.
const $ = (id) => document.getElementById(id);
const data = JSON.parse($('les-data').textContent);

// Theme: follow the system, then cycle light / dark on click (not saved).
const themeBtn = $('themeBtn');
if (themeBtn) themeBtn.addEventListener('click', () => {
  const root = document.documentElement;
  const dark = root.dataset.theme ? root.dataset.theme === 'dark'
    : window.matchMedia('(prefers-color-scheme: dark)').matches;
  root.dataset.theme = dark ? 'light' : 'dark';
});

// Findings filters.
const rows = Array.from(document.querySelectorAll('details.fr'));
const fSev = $('fSev'), fDom = $('fDom'), fSt = $('fSt'), fQ = $('fQ');
function applyFilters() {
  const q = (fQ.value || '').trim().toLowerCase();
  let shown = 0;
  for (const r of rows) {
    const ok = (!fSev.value || r.dataset.sev === fSev.value) &&
      (!fDom.value || r.dataset.dom === fDom.value) &&
      (!fSt.value || r.dataset.st === fSt.value) &&
      (!q || r.dataset.text.includes(q));
    r.hidden = !ok;
    if (ok) shown++;
  }
  $('fCount').textContent = '(' + shown + ' of ' + rows.length + ')';
  $('fEmpty').hidden = shown !== 0;
}
if (fSev) {
  // Start on failures when there are any, otherwise show everything.
  if (rows.some((r) => r.dataset.st === 'fail')) fSt.value = 'fail';
  [fSev, fDom, fSt].forEach((el) => el.addEventListener('change', applyFilters));
  fQ.addEventListener('input', applyFilters);
  applyFilters();
}

// Self-check: answers live in this page only.
const self = Array.from(document.querySelectorAll('#self input[type=checkbox]'));
const selfScore = $('selfScore');
function updateSelf() { selfScore.textContent = String(self.filter((c) => c.checked).length); }
self.forEach((c) => c.addEventListener('change', updateSelf));

// Copy buttons for fix commands.
document.querySelectorAll('button.copy').forEach((b) => b.addEventListener('click', () => {
  const text = b.dataset.copy || '';
  const done = () => { b.textContent = 'copied'; setTimeout(() => { b.textContent = 'copy'; }, 1500); };
  if (navigator.clipboard && navigator.clipboard.writeText) {
    navigator.clipboard.writeText(text).then(done, () => {});
  }
}));

// Export JSON (a local download; nothing is sent anywhere). Self-check
// answers are included only if the user ticked any.
const exportBtn = $('exportBtn');
if (exportBtn) exportBtn.addEventListener('click', () => {
  const out = Object.assign({}, data);
  const ticked = self.filter((c) => c.checked).map((c) => c.value);
  if (ticked.length) out.self_attestation = { score: ticked.length, of: self.length, answered_yes: ticked };
  const blob = new Blob([JSON.stringify(out, null, 2) + '\n'], { type: 'application/json' });
  const a = document.createElement('a');
  a.href = URL.createObjectURL(blob);
  a.download = (document.body.dataset.basename || 'les-report') + '.json';
  document.body.appendChild(a);
  a.click();
  setTimeout(() => { URL.revokeObjectURL(a.href); a.remove(); }, 0);
});

const printBtn = $('printBtn');
if (printBtn) printBtn.addEventListener('click', () => window.print());
})();
