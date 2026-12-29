(function () {
  var root = document.documentElement;
  root.classList.add('js');
  function storedTheme() {
    try {
      var value = localStorage.getItem('easley-theme');
      return value === 'dark' || value === 'light' ? value : null;
    } catch (e) { return null; }
  }
  var saved = storedTheme();
  if (saved) { root.setAttribute('data-theme', saved); }
  var media = window.matchMedia('(prefers-color-scheme: dark)');
  function syncButtons() {
    var dark = (root.getAttribute('data-theme') || (media.matches ? 'dark' : 'light')) === 'dark';
    document.querySelectorAll('[data-theme-toggle]').forEach(function (button) {
      var label = button.getAttribute(dark ? 'data-theme-label-light' : 'data-theme-label-dark');
      button.setAttribute('aria-label', label);
      button.setAttribute('title', label);
    });
  }
  document.addEventListener('DOMContentLoaded', function () {
    document.querySelectorAll('[data-theme-toggle]').forEach(function (button) {
      button.addEventListener('click', function () {
        var current = root.getAttribute('data-theme') || (media.matches ? 'dark' : 'light');
        var next = current === 'dark' ? 'light' : 'dark';
        root.setAttribute('data-theme', next);
        try { localStorage.setItem('easley-theme', next); } catch (e) {}
        syncButtons();
      });
    });
    syncButtons();
  });
  if (media.addEventListener) { media.addEventListener('change', syncButtons); }
  else if (media.addListener) { media.addListener(syncButtons); }
})();
