// Theme toggle. Classic script, loaded sync in <head> so a saved theme applies
// before first paint. Light by default; dark only by the toggle or a saved choice.
// The choice is kept in localStorage under "itf-theme" and never sent anywhere.
(function () {
  var KEY = 'itf-theme', root = document.documentElement;
  try {
    var v = localStorage.getItem(KEY);
    root.setAttribute('data-theme', v === 'dark' ? 'dark' : 'light');
  } catch (e) { root.setAttribute('data-theme', 'light'); }
  function dark() { return root.getAttribute('data-theme') === 'dark'; }
  function bind() {
    var btns = [].slice.call(document.querySelectorAll('[data-theme-toggle]'));
    function sync() { btns.forEach(function (b) { b.setAttribute('aria-pressed', String(dark())); }); }
    btns.forEach(function (b) {
      b.hidden = false;
      b.addEventListener('click', function () {
        var next = dark() ? 'light' : 'dark';
        root.setAttribute('data-theme', next);
        try { localStorage.setItem(KEY, next); } catch (e) { /* ignore */ }
        sync();
      });
    });
    sync();
  }
  if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', bind);
  else bind();
})();
