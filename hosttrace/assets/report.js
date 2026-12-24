document.documentElement.classList.add('js');
(function () {
  var table = document.querySelector('.tl'), rows = [].slice.call(table.tBodies[0].rows);
  var key = document.getElementById('key'), all = document.getElementById('all'), find = document.getElementById('find'), count = document.getElementById('count'), zone = document.getElementById('zone');
  function show() {
    var q = find.value.toLowerCase(), n = 0;
    rows.forEach(function (r) {
      var ok = !q || r.textContent.toLowerCase().indexOf(q) > -1;
      r.hidden = !ok;
      if (ok && (table.classList.contains('all') || !r.classList.contains('minor'))) n++;
    });
    count.textContent = n + (n === 1 ? ' row' : ' rows');
  }
  function mode(full) { table.classList.toggle('all', full); all.setAttribute('aria-pressed', full); key.setAttribute('aria-pressed', !full); show(); }
  key.onclick = function () { mode(false); }; all.onclick = function () { mode(true); }; find.oninput = show;
  if (zone) zone.onclick = function () {
    var on = zone.getAttribute('aria-pressed') !== 'true'; zone.setAttribute('aria-pressed', on);
    document.querySelectorAll('[data-local]').forEach(function (t) { var x = t.textContent; t.textContent = t.dataset.local; t.dataset.local = x; });
  };
  function open() { var t = location.hash && document.getElementById(location.hash.slice(1)); if (t && t.tagName === 'DETAILS') { t.open = true; t.scrollIntoView(); } }
  window.addEventListener('hashchange', open); open();
  window.addEventListener('beforeprint', function () { document.querySelectorAll('details').forEach(function (d) { d.open = true; }); });
  show();
})();
