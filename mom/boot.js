/* Opens a sealed page. Everything readable lives encrypted in v/; the key comes once in the link (#k=...)
   and stays on this device. Generic on purpose: no names or topics in this file. */
(function () {
  var VK = 'md-vault-mom', JK = 'md-jx-mom', TOK = /^[A-Za-z0-9_-]{43}$/;
  var ls = { get: function (k) { try { return localStorage.getItem(k); } catch (e) { return null; } }, set: function (k, v) { try { v == null ? localStorage.removeItem(k) : localStorage.setItem(k, v); } catch (e) {} } };
  var h = new URLSearchParams(location.hash.slice(1)), k = h.get('k');
  if (k && TOK.test(k)) ls.set(VK, k);
  if (h.has('j')) ls.set(JK, h.get('j') == '0' ? null : '1');
  var root = document.documentElement.getAttribute('data-root') || '', page = document.documentElement.getAttribute('data-v');

  function b64(s) { s = s.replace(/-/g, '+').replace(/_/g, '/'); s += '='.repeat((4 - s.length % 4) % 4); var t = atob(s), u = new Uint8Array(t.length); for (var i = 0; i < t.length; i++) u[i] = t.charCodeAt(i); return u; }
  function lock(bad) {
    var d = document.createElement('div'); d.className = 'lk';
    d.innerHTML = '<div class="box"><img src="' + root + 'icon.png" alt="" width="64" height="64"><h1>' + (bad ? 'That key didn’t work' : 'This page is private') + '</h1><p>' +
      (bad ? 'Ask for a fresh link.' : 'Open it with the link you were sent, and this ' + (navigator.maxTouchPoints > 1 ? 'iPad' : 'device') + ' will remember it.') +
      '</p><form><label for="k">Or paste the key</label><input id="k" autocomplete="off" autocapitalize="off" spellcheck="false"><button type="submit">Open</button></form><p class="err" id="err"></p></div>';
    document.body.innerHTML = ''; document.body.appendChild(d);
    d.querySelector('form').addEventListener('submit', function (e) {
      e.preventDefault(); var v = d.querySelector('#k').value.trim().replace(/^.*#k=/, '').replace(/&.*$/, '');
      if (!TOK.test(v)) { d.querySelector('#err').textContent = 'That doesn’t look like the whole key. It’s 43 letters and numbers.'; return; }
      ls.set(VK, v); location.hash = 'k=' + v; location.reload();
    });
  }
  var tok = ls.get(VK);
  if (!tok) { if (document.body) lock(); else document.addEventListener('DOMContentLoaded', function () { lock(); }); return; }
  /* keep the key in the address so Add to Home Screen (its own storage on iPad) carries it */
  if (!/[#&]k=/.test(location.hash)) try { history.replaceState(null, '', location.pathname + location.search + '#k=' + tok + (ls.get(JK) == '1' ? '&j' : '')); } catch (e) {}
  if (!(window.crypto && crypto.subtle)) { document.addEventListener('DOMContentLoaded', function () { lock(true); }); return; }
  var S = crypto.subtle, EC = { name: 'ECDH', namedCurve: 'P-256' };
  Promise.all([
    fetch(root + 'v/pub.json').then(function (r) { return r.json(); }),
    fetch(root + 'v/' + page + '.enc', { cache: 'no-cache' }).then(function (r) { if (!r.ok) throw 0; return r.json(); })
  ]).then(function (a) {
    var pub = a[0], box = a[1], priv;
    return S.importKey('jwk', { kty: 'EC', crv: 'P-256', x: pub.x, y: pub.y, d: tok, ext: true }, EC, false, ['deriveBits'])
      .then(function (p) { priv = p; return S.importKey('raw', b64(box.epk), EC, false, []); })
      .then(function (epk) { return S.deriveBits({ name: 'ECDH', public: epk }, priv, 256); })
      .then(function (z) { return S.importKey('raw', z, 'HKDF', false, ['deriveKey']); })
      .then(function (hk) { return S.deriveKey({ name: 'HKDF', hash: 'SHA-256', salt: new Uint8Array(32), info: new TextEncoder().encode('momma-dash vault v1') }, hk, { name: 'AES-GCM', length: 256 }, false, ['decrypt']); })
      .then(function (key) { return S.decrypt({ name: 'AES-GCM', iv: b64(box.iv) }, key, b64(box.ct)); });
  }).then(function (pt) {
    var html = JSON.parse(new TextDecoder().decode(pt));
    document.open(); document.write(html); document.close();
  }, function () { var go = function () { lock(true); }; if (document.body) go(); else document.addEventListener('DOMContentLoaded', go); });
})();
