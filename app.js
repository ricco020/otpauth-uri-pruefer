(function () {
  var $ = function (id) { return document.getElementById(id); };
  var timer = null, current = null;
  function esc(s) { return String(s).replace(/[&<>"]/g, function (c) { return { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;' }[c]; }); }
  function row(k, v, cls) { return '<tr><th>' + esc(k) + '</th><td class="' + (cls || '') + '">' + esc(v) + '</td></tr>'; }
  function tick() {
    if (!current) return;
    var r = current, now = Date.now() / 1000;
    var counter = r.type === 'totp' ? Math.floor(now / r.period) : parseInt(r.params.counter, 10) || 0;
    OTP.hotp(r.secretBytes, counter, r.digits, r.algorithm, window.crypto.subtle).then(function (code) {
      var left = r.type === 'totp' ? Math.ceil(r.period - (now % r.period)) : null;
      $('code').innerHTML = '<span class="big">' + esc(code.replace(/(\d{3})(?=\d)/g, '$1 ')) + '</span>' +
        (left !== null ? '<span class="left">noch ' + left + ' s</span>' : '<span class="left">Zähler ' + counter + '</span>');
    });
  }
  function check() {
    clearInterval(timer); current = null; $('code').innerHTML = '';
    var v = $('uri').value.trim();
    if (!v) { $('out').innerHTML = ''; return; }
    var r = OTP.parseUri(v), h = '<table>';
    if (r.type) h += row('Typ', r.type.toUpperCase());
    if (r.label !== undefined) { h += row('Konto', r.account || '(leer)'); h += row('Aussteller (issuer)', r.params.issuer || r.labelIssuer || '(fehlt)', r.params.issuer ? 'ok' : 'warn'); }
    if (r.secretBytes) h += row('Secret', (r.secretBytes.length * 8) + ' Bit', r.secretBytes.length >= 20 ? 'ok' : (r.secretBytes.length >= 16 ? '' : 'warn'));
    if (r.algorithm) h += row('Algorithmus', r.algorithm);
    if (r.digits) h += row('Stellen', r.digits);
    if (r.period) h += row('Periode', r.period + ' s');
    h += '</table>';
    r.errors.forEach(function (e) { h += '<p class="verdict bad">Fehler: ' + esc(e) + '</p>'; });
    r.warnings.forEach(function (w) { h += '<p class="verdict warn">Hinweis: ' + esc(w) + '</p>'; });
    if (!r.errors.length && !r.warnings.length) h += '<p class="verdict ok">Keine Auffälligkeiten. Vergleichen Sie den Code unten mit dem Code Ihrer App.</p>';
    $('out').innerHTML = h;
    if (!r.errors.length && r.secretBytes && r.secretBytes.length) { current = r; tick(); timer = setInterval(tick, 1000); }
  }
  $('uri').addEventListener('input', check);
  $('demo').addEventListener('click', function () {
    $('uri').value = 'otpauth://totp/Beispiel:max@example.com?secret=JBSWY3DPEHPK3PXP&issuer=Beispiel&period=30';
    check();
  });
})();
