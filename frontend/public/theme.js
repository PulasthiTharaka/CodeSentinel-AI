// Runs before first paint so a saved light theme does not flash dark.
try {
  if (localStorage.getItem('cs-theme') === 'light') document.documentElement.dataset.theme = 'light';
} catch {
  // Storage is blocked: keep the default.
}
