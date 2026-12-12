(function (root) {
  var B32 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
  function base32Decode(s) {
    var clean = String(s).toUpperCase().replace(/[\s-]/g, '').replace(/=+$/, '');
    var bits = 0, val = 0, out = [], bad = [];
    for (var i = 0; i < clean.length; i++) {
      var idx = B32.indexOf(clean[i]);
      if (idx < 0) { bad.push(clean[i]); continue; }
      val = (val << 5) | idx; bits += 5;
      if (bits >= 8) { out.push((val >>> (bits - 8)) & 255); bits -= 8; }
    }
    return { bytes: new Uint8Array(out), invalid: bad, chars: clean.length };
  }
  function parseUri(uri) {
    var r = { errors: [], warnings: [], params: {} };
    var m = /^otpauth:\/\/([^/?#]+)\/([^?#]*)(\?[^#]*)?$/i.exec(String(uri).trim());
    if (!m) { r.errors.push('Kein gültiger otpauth://-URI (Schema otpauth://TYP/LABEL?PARAMETER erwartet).'); return r; }
    r.type = m[1].toLowerCase();
    try { r.label = decodeURIComponent(m[2]); } catch (e) { r.label = m[2]; r.warnings.push('Label ist nicht sauber URL-kodiert.'); }
    var q = (m[3] || '').slice(1).split('&');
    for (var i = 0; i < q.length; i++) {
      if (!q[i]) continue;
      var kv = q[i].split('='), k = kv[0].toLowerCase(), v = kv.slice(1).join('=');
      try { v = decodeURIComponent(v.replace(/\+/g, '%20')); } catch (e) {}
      if (r.params[k] !== undefined) r.warnings.push('Parameter "' + k + '" kommt doppelt vor.');
      r.params[k] = v;
    }
    var p = r.params;
    if (r.type !== 'totp' && r.type !== 'hotp') r.errors.push('Typ "' + r.type + '" unbekannt: erlaubt sind totp und hotp.');
    if (!p.secret) r.errors.push('Parameter "secret" fehlt.');
    else {
      var d = base32Decode(p.secret);
      r.secretBytes = d.bytes;
      if (d.invalid.length) r.errors.push('Secret enthält Zeichen außerhalb von Base32 (A-Z, 2-7): ' + d.invalid.slice(0, 5).join(' '));
      if (/=/.test(p.secret)) r.warnings.push('Secret enthält "="-Auffüllung. Die Key-URI-Spezifikation sieht sie nicht vor, manche Apps lehnen sie ab.');
      if (d.bytes.length < 16) r.warnings.push('Secret ist nur ' + (d.bytes.length * 8) + ' Bit lang. RFC 4226 verlangt mindestens 128 Bit und empfiehlt 160 Bit.');
    }
    var alg = (p.algorithm || 'SHA1').toUpperCase();
    if (['SHA1', 'SHA256', 'SHA512'].indexOf(alg) < 0) r.errors.push('algorithm "' + p.algorithm + '" unbekannt (SHA1, SHA256, SHA512).');
    else if (alg !== 'SHA1') r.warnings.push('algorithm=' + alg + ': laut Key-URI-Spezifikation wird dieser Parameter von Google Authenticator derzeit ignoriert. Prüfen Sie, ob Ihre App den Code wirklich mit ' + alg + ' berechnet.');
    r.algorithm = alg;
    r.digits = p.digits ? parseInt(p.digits, 10) : 6;
    if (!(r.digits >= 6 && r.digits <= 8) || String(r.digits) !== String(p.digits || 6)) r.errors.push('digits muss 6, 7 oder 8 sein.');
    else if (r.digits !== 6) r.warnings.push('digits=' + r.digits + ': laut Key-URI-Spezifikation ignoriert Google Authenticator diesen Wert derzeit.');
    if (r.type === 'totp') {
      r.period = p.period ? parseInt(p.period, 10) : 30;
      if (!(r.period > 0) || String(r.period) !== String(p.period || 30)) r.errors.push('period muss eine positive ganze Zahl sein.');
      else if (r.period !== 30) r.warnings.push('period=' + r.period + ': laut Key-URI-Spezifikation ignoriert Google Authenticator diesen Wert derzeit.');
    }
    if (r.type === 'hotp' && p.counter === undefined) r.errors.push('HOTP braucht den Parameter "counter".');
    var li = r.label.indexOf(':');
    r.labelIssuer = li >= 0 ? r.label.slice(0, li) : '';
    r.account = li >= 0 ? r.label.slice(li + 1).replace(/^\s+/, '') : r.label;
    if (!p.issuer) r.warnings.push('Parameter "issuer" fehlt. Die Spezifikation empfiehlt ihn dringend, sonst zeigen Apps oft nur den Kontonamen.');
    else if (r.labelIssuer && r.labelIssuer !== p.issuer) r.warnings.push('issuer im Label ("' + r.labelIssuer + '") und Parameter issuer ("' + p.issuer + '") stimmen nicht überein.');
    return r;
  }
  function hotp(keyBytes, counter, digits, alg, subtle) {
    var buf = new ArrayBuffer(8), view = new DataView(buf);
    view.setUint32(0, Math.floor(counter / 4294967296)); view.setUint32(4, counter >>> 0);
    var name = { SHA1: 'SHA-1', SHA256: 'SHA-256', SHA512: 'SHA-512' }[alg];
    return subtle.importKey('raw', keyBytes, { name: 'HMAC', hash: name }, false, ['sign'])
      .then(function (k) { return subtle.sign('HMAC', k, buf); })
      .then(function (sig) {
        var h = new Uint8Array(sig), o = h[h.length - 1] & 15;
        var bin = ((h[o] & 127) << 24) | (h[o + 1] << 16) | (h[o + 2] << 8) | h[o + 3];
        var s = String(bin % Math.pow(10, digits));
        while (s.length < digits) s = '0' + s;
        return s;
      });
  }
  root.OTP = { base32Decode: base32Decode, parseUri: parseUri, hotp: hotp };
})(typeof window !== 'undefined' ? window : globalThis);
