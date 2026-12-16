// Runs before first paint so the saved theme does not flash.
(() => {
  let t = null;
  try { t = localStorage.getItem('theme'); } catch { /* ignore */ }
  if (t !== 'light' && t !== 'dark') t = matchMedia('(prefers-color-scheme: dark)').matches ? 'dark' : 'light';
  document.documentElement.dataset.theme = t;
})();
