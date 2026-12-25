// Send to TV Router. The page is plain http, so
// the config is sealed on this phone before it is sent: HPKE with X-Wing
// (ML-KEM-768 + X25519), HKDF-SHA256 and ChaCha20-Poly1305 (phoneCrypto,
// loaded just before this script) to the TV's session key. The key is in the
// page; the QR code's #h= part, which browsers never send over the network,
// holds its SHA-256, so a key swapped on the way is caught.
// Only the sealed blob is posted; the inputs have no names, so the page
// without this script posts nothing readable. Nothing here uses innerHTML;
// text from files or the server is only ever set with textContent.
(function () {
  'use strict';
  var $ = function (id) {
    return document.getElementById(id);
  };
  var app = $('app');
  var backupMode = !!app && app.getAttribute('data-mode') === 'backup';
  var form = $(backupMode ? 'backup-form' : 'form');
  if (!app || !form || !window.fetch || !window.FormData) return;

  function b64urlToBytes(s) {
    s = s.replace(/-/g, '+').replace(/_/g, '/');
    while (s.length % 4) s += '=';
    var bin = atob(s),
      out = new Uint8Array(bin.length);
    for (var i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
    return out;
  }
  function bytesToB64(b) {
    var bin = '';
    for (var i = 0; i < b.length; i += 0x8000) bin += String.fromCharCode.apply(null, b.subarray(i, i + 0x8000));
    return btoa(bin);
  }
  function bytesToB64url(b) {
    return bytesToB64(b).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
  }
  // Seals go to the TV with this info, as the TV's Open expects.
  var INFO = 'tv-router phonesend v2';
  var KEY_LEN = 1216;
  var ENC_LEN = 1120;
  // The TV's key comes from the page. With the QR code's #h=… (an address
  // typed by hand has none) the key's SHA-256 must match it: a page whose
  // key was swapped on the way is refused. Any h= counts, so a damaged one
  // is refused too rather than skipping the check.
  var pageKey = app.getAttribute('data-key') || '';
  var m = /(?:^#|&)h=([^&]*)/.exec(location.hash);
  var keyHash = m ? m[1] : null;
  var tvKey = null;
  var keyProblem = '';
  try {
    if (!window.phoneCrypto || !window.crypto || !crypto.getRandomValues)
      keyProblem = 'This browser can\u2019t encrypt the file. Update it, or try another browser.';
    else {
      tvKey = b64urlToBytes(pageKey);
      if (tvKey.length !== KEY_LEN) {
        tvKey = null;
        keyProblem = 'The address is incomplete. Scan the code on the TV again.';
      } else if (
        keyHash !== null &&
        (!/^[A-Za-z0-9_-]{43}$/.test(keyHash) || bytesToB64url(phoneCrypto.sha256(tvKey)) !== keyHash)
      ) {
        tvKey = null;
        keyProblem =
          'This page doesn\u2019t match the code on the TV, so it may have been changed on the way. Don\u2019t send anything; scan the code on the TV again.';
      }
    }
  } catch (e) {
    tvKey = null;
    keyProblem = 'The address is incomplete. Scan the code on the TV again.';
  }

  // Seals obj, as JSON, to the TV: the encapsulation (ENC_LEN bytes), then
  // the ciphertext.
  function seal(obj) {
    var enc = new TextEncoder();
    return phoneCrypto.seal(tvKey, enc.encode(INFO), enc.encode(JSON.stringify(obj)));
  }

  if (backupMode) {
    backupPage();
    return;
  }

  var MAX = 65536;
  var CODES = (
    'AD AE AF AG AI AL AM AO AQ AR AS AT AU AW AX AZ BA BB BD BE BF BG BH BI BJ BL BM BN BO BQ BR BS BT BV BW BY BZ ' +
    'CA CC CD CF CG CH CI CK CL CM CN CO CR CU CV CW CX CY CZ DE DJ DK DM DO DZ EC EE EG EH ER ES ET FI FJ FK FM FO FR GA GB ' +
    'GD GE GF GG GH GI GL GM GN GP GQ GR GS GT GU GW GY HK HM HN HR HT HU ID IE IL IM IN IO IQ IR IS IT JE JM JO JP KE KG KH ' +
    'KI KM KN KP KR KW KY KZ LA LB LC LI LK LR LS LT LU LV LY MA MC MD ME MF MG MH MK ML MM MN MO MP MQ MR MS MT MU MV MW MX ' +
    'MY MZ NA NC NE NF NG NI NL NO NP NR NU NZ OM PA PE PF PG PH PK PL PM PN PR PS PT PW PY QA RE RO RS RU RW SA SB SC SD SE ' +
    'SG SH SI SJ SK SL SM SN SO SR SS ST SV SX SY SZ TC TD TF TG TH TJ TK TL TM TN TO TR TT TV TW TZ UA UG UM US UY UZ VA VC ' +
    'VE VG VI VN VU WF WS YE YT ZA ZM ZW'
  ).split(' ');
  // "UK,NZ+": the countries on the TV, a plus for one that has no room for
  // another spare.
  var full = [];
  var known = (app.getAttribute('data-known') || '')
    .split(',')
    .map(function (c) {
      if (c.slice(-1) !== '+') return c;
      full.push(c.slice(0, -1));
      return c.slice(0, -1);
    })
    .filter(function (c) {
      return /^[A-Z]{2}$/.test(c);
    });

  var names = null;
  try {
    names = new Intl.DisplayNames([navigator.language || 'en', 'en'], { type: 'region' });
  } catch (e) {
    names = null;
  }
  function nameOf(c) {
    try {
      var n = names && names.of(c);
      return n && n !== c ? n : c;
    } catch (e) {
      return c;
    }
  }

  // ---- Country: a picker instead of the plain two-letter box ----
  var ccBox = $('cc');
  var sel = document.createElement('select');
  sel.id = 'cc';
  sel.required = true;
  function opt(parent, value, text) {
    var o = document.createElement('option');
    o.value = value;
    o.textContent = text;
    parent.appendChild(o);
  }
  opt(sel, '', 'Choose a country');
  if (known.length) {
    var g = document.createElement('optgroup');
    g.label = 'Already on your TV';
    known.forEach(function (c) {
      opt(g, c, nameOf(c) + ' (' + c + ')');
    });
    sel.appendChild(g);
  }
  var all = document.createElement('optgroup');
  all.label = 'All countries';
  CODES.filter(function (c) {
    return known.indexOf(c) < 0;
  })
    .map(function (c) {
      return [nameOf(c), c];
    })
    .sort(function (a, b) {
      return a[0].localeCompare(b[0]);
    })
    .forEach(function (p) {
      opt(all, p[1], p[0] + ' (' + p[1] + ')');
    });
  sel.appendChild(all);
  ccBox.parentNode.replaceChild(sel, ccBox);
  var ccHint = $('cc-hint');
  var userPicked = false;
  sel.addEventListener('change', function () {
    userPicked = true;
    showCountryHint(false);
  });
  function showCountryHint(guessed) {
    var c = sel.value;
    if (!c) {
      ccHint.textContent = '';
      ccHint.className = 'hint';
      return;
    }
    var t = guessed ? 'Guessed from the file name. Check it. ' : '';
    if (full.indexOf(c) >= 0)
      t += nameOf(c) + ' has all the spares it can hold. On the TV you can only replace its main config.';
    else if (known.indexOf(c) >= 0)
      t += 'Your TV already has ' + nameOf(c) + '. There you can replace it or add this one as a spare.';
    ccHint.textContent = t;
    ccHint.className = 'hint';
  }

  // ---- The file (or pasted text): checked here first, again on the TV ----
  var file = $('file');
  var text = $('text');
  var drop = $('drop');
  var fileTitle = $('file-title');
  var fileSub = $('file-sub');
  var fileOk = false;
  var configText = '';
  var isLink = false;
  var socksWarn = $('socks-warn');

  // What a pasted link is, from its shape only; the TV checks the rest. Only
  // the server is ever shown: the link holds a password.
  function readLink(t) {
    var m = /^([a-z][a-z0-9+.-]*):\/\/([^]*)$/i.exec(t.trim());
    if (!m) return null;
    var kind = { ss: 'Shadowsocks', socks5: 'SOCKS5', hysteria2: 'Hysteria 2', hy2: 'Hysteria 2' }[m[1].toLowerCase()];
    if (!kind) return { problem: 'Only ss://, socks5:// and hysteria2:// links work.' };
    if (/[\r\n]/.test(m[2])) return { problem: 'Paste one link at a time, on one line.' };
    var main = m[2].split(/[?#]/)[0];
    var server = main.slice(main.lastIndexOf('@') + 1).replace(/\/$/, '');
    var host = /^([\w.-]+|\[[\da-f:.]+\])$/i;
    var port = /:\d{1,5}$/;
    if (kind === 'Hysteria 2') {
      port = /:\d{1,5}([,-]\d{1,5})*$/; // there can be several, or none
      if (host.test(server)) server += ':443';
    }
    if (!port.test(server) || !host.test(server.replace(port, '')) || (kind === 'Shadowsocks' && main.indexOf('@') < 0))
      return { problem: 'This link isn’t complete. It needs the proxy’s address and port.' };
    return { kind: kind, server: server };
  }
  function looksLikeConfig(t) {
    return /^\s*\[Interface\]\s*$/im.test(t) && /^\s*PrivateKey\s*=/im.test(t) && /^\s*\[Peer\]\s*$/im.test(t);
  }
  function endpointOf(t) {
    var m = t.match(/^\s*Endpoint\s*=\s*(\S+)/im);
    return m ? m[1] : '';
  }
  // A two-letter upper-case part of the file name that is a country code,
  // e.g. "IN" in "tv-IN-12.conf". Lower-case parts are ignored ("my", "tv"
  // and "de" are country codes too), and only a single clear match is used.
  function guessCountry(name) {
    var found = name
      .replace(/\.conf$/i, '')
      .split(/[^A-Za-z]+/)
      .filter(function (p) {
        return /^[A-Z]{2}$/.test(p) && (CODES.indexOf(p) >= 0 || known.indexOf(p) >= 0);
      })
      .filter(function (v, i, a) {
        return a.indexOf(v) === i;
      });
    return found.length === 1 ? found[0] : '';
  }
  function setFileState(ok, title, sub) {
    fileOk = ok;
    drop.className = 'drop' + (ok ? ' has' : title ? ' bad' : '');
    fileTitle.textContent = title || 'Choose the .conf file';
    fileSub.textContent = sub || 'From Files or Downloads';
    if (!ok) socksWarn.hidden = true;
  }
  function inspect(t, fileName) {
    configText = '';
    var link = readLink(t);
    isLink = !!link;
    if (link && link.problem) {
      setFileState(false, fileName || 'Pasted link', link.problem);
      return;
    }
    if (!link && !looksLikeConfig(t)) {
      setFileState(
        false,
        fileName || 'Pasted text',
        'This doesn’t look like a WireGuard or AmneziaWG config or a proxy link. A config needs [Interface], PrivateKey and [Peer].'
      );
      return;
    }
    configText = t;
    if (link) {
      setFileState(true, fileName || 'Pasted link', link.kind + ' proxy, server ' + link.server);
      socksWarn.hidden = link.kind !== 'SOCKS5';
    } else {
      var ep = endpointOf(t);
      setFileState(true, fileName || 'Pasted config', ep ? 'Server ' + ep : 'WireGuard or AmneziaWG config');
      socksWarn.hidden = true;
    }
    if (!userPicked) {
      var g = fileName ? guessCountry(fileName) : '';
      sel.value = g;
      showCountryHint(!!g);
    }
  }
  file.addEventListener('change', function () {
    var f = file.files && file.files[0];
    if (!f) {
      configText = '';
      setFileState(false, '', '');
      return;
    }
    if (f.size > MAX) {
      configText = '';
      setFileState(false, f.name, 'Too large to be a WireGuard or AmneziaWG config or a proxy link.');
      return;
    }
    text.value = '';
    var rd = new FileReader();
    rd.onload = function () {
      inspect(String(rd.result || ''), f.name);
    };
    rd.onerror = function () {
      setFileState(false, f.name, 'Couldn’t read this file. Try pasting it instead.');
    };
    rd.readAsText(f);
  });
  text.addEventListener('input', function () {
    if (file.value) file.value = '';
    if (!text.value.trim()) {
      configText = '';
      setFileState(false, '', '');
      return;
    }
    if (text.value.length > MAX) {
      configText = '';
      setFileState(false, 'Pasted text', 'Too long to be a WireGuard or AmneziaWG config or a proxy link.');
      return;
    }
    inspect(text.value, '');
  });

  if (keyProblem) {
    var fe = $('form-err');
    fe.textContent = keyProblem;
    fe.hidden = false;
  }

  // ---- Sending, then waiting for Import on the TV ----
  var send = $('send');
  var formView = $('form-view');
  var resultView = $('result');
  var resIcon = $('res-icon');
  var resTitle = $('res-title');
  var resText = $('res-text');
  var resMore = $('res-more');
  var again = $('again');
  var formErr = $('form-err');
  var ICONS = {
    wait: null,
    ok: 'M5 13l4 4L19 7',
    err: 'M6 6l12 12M18 6L6 18'
  };
  function setIcon(kind) {
    while (resIcon.firstChild) resIcon.removeChild(resIcon.firstChild);
    if (kind === 'wait') {
      var s = document.createElement('div');
      s.className = 'spin';
      resIcon.appendChild(s);
      return;
    }
    var ns = 'http://www.w3.org/2000/svg';
    var svg = document.createElementNS(ns, 'svg');
    svg.setAttribute('viewBox', '0 0 24 24');
    svg.setAttribute('fill', 'none');
    svg.setAttribute('stroke', 'currentColor');
    svg.setAttribute('stroke-width', '2.5');
    svg.setAttribute('stroke-linecap', 'round');
    svg.setAttribute('aria-hidden', 'true');
    var p = document.createElementNS(ns, 'path');
    p.setAttribute('d', ICONS[kind]);
    svg.appendChild(p);
    resIcon.appendChild(svg);
  }
  function showResult(kind, title, body, more, canAgain) {
    formView.hidden = true;
    resultView.hidden = false;
    resultView.className = 'card result' + (kind === 'ok' ? ' ok' : kind === 'err' ? ' err' : '');
    setIcon(kind);
    resTitle.textContent = title;
    resText.textContent = body || '';
    resMore.textContent = more || '';
    again.hidden = !canAgain;
    resTitle.focus();
  }
  function formError(msg) {
    formErr.textContent = msg;
    formErr.hidden = !msg;
    if (msg) formErr.scrollIntoView({ block: 'center', behavior: 'smooth' });
  }
  function busy(on) {
    send.disabled = on;
    send.textContent = on ? 'Sending…' : 'Send to TV';
  }

  var closedText =
    'The TV stopped receiving: Send from phone was closed or its time ran out. Open it again on the TV to send more.';

  form.addEventListener('submit', function (e) {
    e.preventDefault();
    formError('');
    if (!tvKey) {
      formError(keyProblem);
      return;
    }
    if (!fileOk || !configText) {
      formError('Choose the WireGuard or AmneziaWG .conf file, or paste its contents or a proxy link.');
      return;
    }
    if (!sel.value) {
      formError('Choose the country this is for.');
      sel.focus();
      return;
    }
    busy(true);
    var country = sel.value;
    var body = new FormData();
    try {
      body.append('sealed', bytesToB64(seal({ country: country, config: configText })));
    } catch (err) {
      busy(false);
      formError('This browser couldn\u2019t encrypt the file. Update it, or try another browser.');
      return;
    }
    fetch(location.pathname, {
      method: 'POST',
      body: body,
      headers: { Accept: 'application/json' },
      credentials: 'same-origin',
      cache: 'no-store'
    })
      .then(function (r) {
        return r
          .json()
          .catch(function () {
            return {};
          })
          .then(function (j) {
            return { r: r, j: j };
          });
      })
      .then(
        function (x) {
          busy(false);
          if (!x.r.ok || !x.j.ok) {
            if (x.r.status === 410) {
              showResult('err', 'Send from phone is closed', closedText, '', false);
              return;
            }
            formError(x.j.message || 'The TV refused the file (error ' + x.r.status + ').');
            return;
          }
          showResult(
            'wait',
            'Now look at your TV',
            'Choose Import on the TV to add ' + nameOf(country) + '.',
            'Nothing is saved until you do.',
            false
          );
          poll(x.j.id, country);
        },
        function () {
          busy(false);
          formError(
            'Couldn’t reach the TV. Check that Send from phone is still open on the TV and that this phone is on the same Wi-Fi.'
          );
        }
      );
  });

  function poll(id, country) {
    var stopAt = Date.now() + 20 * 60 * 1000;
    var misses = 0;
    function tick() {
      if (Date.now() > stopAt) {
        showResult(
          'err',
          'Still waiting for the TV',
          'Answer the question on the TV, then send again if needed.',
          '',
          true
        );
        return;
      }
      fetch(location.pathname + '/status?id=' + encodeURIComponent(id), {
        headers: { Accept: 'application/json' },
        credentials: 'same-origin',
        cache: 'no-store'
      })
        .then(function (r) {
          if (r.status === 410) throw new Error('closed');
          return r.json();
        })
        .then(function (j) {
          misses = 0;
          if (j.state === 'imported') {
            showResult(
              'ok',
              nameOf(country) + ' added to your TV',
              j.message || '',
              isLink
                ? 'If the link is saved on this phone, delete it: it can hold your proxy’s password.'
                : 'Now delete the .conf file from this phone: it contains the key to your VPN connection.',
              true
            );
          } else if (j.state === 'declined') {
            showResult('err', 'Not imported', 'Don’t import was chosen on the TV.', '', true);
          } else if (j.state === 'failed') {
            showResult('err', 'The TV couldn’t import it', j.message || '', '', true);
          } else {
            setTimeout(tick, 1500);
          }
        })
        .catch(function () {
          // A few misses can be Wi-Fi hiccups; after that the TV has closed.
          if (++misses >= 3) {
            showResult('err', 'Send from phone is closed', closedText, '', false);
            return;
          }
          setTimeout(tick, 2000);
        });
    }
    setTimeout(tick, 1200);
  }

  again.addEventListener('click', function () {
    form.reset();
    configText = '';
    userPicked = false;
    setFileState(false, '', '');
    showCountryHint(false);
    resultView.hidden = true;
    formView.hidden = false;
    window.scrollTo(0, 0);
  });

  // ---- Back up and restore (backup sessions) ----
  // The passphrase is sealed to the TV's session key like a config upload;
  // the TV encrypts the backup with it (age, scrypt), so only the encrypted
  // file comes back to this phone.
  function backupPage() {
    var MIN = 15;
    var MAX_FILE = 1572864;
    var pass1 = $('pass1');
    var pass2 = $('pass2');
    var passHint = $('pass-hint');
    var backupErr = $('backup-err');
    var make = $('make');
    var restoreForm = $('restore-form');
    var rfile = $('rfile');
    var rdrop = $('rdrop');
    var rfileTitle = $('rfile-title');
    var rfileSub = $('rfile-sub');
    var rpass = $('rpass');
    var restoreErr = $('restore-err');
    var restoreBtn = $('restore');
    var formView = $('form-view');
    var resultView = $('result');
    var resIcon = $('res-icon');
    var resTitle = $('res-title');
    var resCode = $('res-code');
    var resText = $('res-text');
    var resMore = $('res-more');
    var download = $('download');
    var again = $('again');
    var fileB64 = '';
    var closedText = 'The TV stopped: Back up with phone was closed or its time ran out. Open it again on the TV.';

    function chars(s) {
      return Array.from(s).length;
    }
    function err(el, msg) {
      el.textContent = msg || '';
      el.hidden = !msg;
      if (msg) el.scrollIntoView({ block: 'center', behavior: 'smooth' });
    }
    if (keyProblem) err(backupErr, keyProblem);

    function checkPass() {
      var n = chars(pass1.value);
      if (!pass1.value) passHint.textContent = '';
      else if (n < MIN) passHint.textContent = n + ' of at least ' + MIN + ' characters.';
      else if (pass2.value && pass2.value !== pass1.value) passHint.textContent = 'The two passphrases differ.';
      else passHint.textContent = 'Long enough. Write it down before you continue.';
    }
    pass1.addEventListener('input', checkPass);
    pass2.addEventListener('input', checkPass);
    function showPass(on) {
      pass1.type = pass2.type = on ? 'text' : 'password';
      $('show').textContent = on ? 'Hide' : 'Show';
    }
    $('show').addEventListener('click', function () {
      showPass(pass1.type === 'password');
    });
    // 20 characters from 32 easy-to-read ones: 100 random bits. 256 is a
    // multiple of 32, so taking each random byte mod 32 is unbiased.
    $('suggest').addEventListener('click', function () {
      var abc = 'abcdefghijkmnpqrstuvwxyz23456789';
      var b = new Uint8Array(20);
      crypto.getRandomValues(b);
      var out = '';
      for (var i = 0; i < b.length; i++) {
        if (i && i % 4 === 0) out += '-';
        out += abc.charAt(b[i] % 32);
      }
      pass1.value = pass2.value = out;
      showPass(true);
      checkPass();
    });

    // The code both screens show: SHA-512 of this request's HPKE
    // encapsulation, fresh for every request, as the TV computes it
    // (phonesend.CompareCode).
    function compareCode(enc) {
      var h = phoneCrypto.sha512(enc);
      var n = (h[0] * 16777216 + h[1] * 65536 + h[2] * 256 + h[3]) % 1000000;
      var s = String(n);
      while (s.length < 6) s = '0' + s;
      return s.slice(0, 3) + ' ' + s.slice(3);
    }
    // Seals obj to the TV; returns the form body and this request's code.
    function sealed(obj) {
      var all = seal(obj);
      var body = new FormData();
      body.append('sealed', bytesToB64(all));
      return { body: body, code: compareCode(all.subarray(0, ENC_LEN)) };
    }
    function send(body) {
      return fetch(location.pathname, {
        method: 'POST',
        body: body,
        headers: { Accept: 'application/json' },
        credentials: 'same-origin',
        cache: 'no-store'
      }).then(function (r) {
        return r
          .json()
          .catch(function () {
            return {};
          })
          .then(function (j) {
            return { r: r, j: j };
          });
      });
    }

    var ICONS = { ok: 'M5 13l4 4L19 7', err: 'M6 6l12 12M18 6L6 18' };
    function setIcon(kind) {
      while (resIcon.firstChild) resIcon.removeChild(resIcon.firstChild);
      if (kind === 'wait') {
        var sp = document.createElement('div');
        sp.className = 'spin';
        resIcon.appendChild(sp);
        return;
      }
      var ns = 'http://www.w3.org/2000/svg';
      var svg = document.createElementNS(ns, 'svg');
      svg.setAttribute('viewBox', '0 0 24 24');
      svg.setAttribute('fill', 'none');
      svg.setAttribute('stroke', 'currentColor');
      svg.setAttribute('stroke-width', '2.5');
      svg.setAttribute('stroke-linecap', 'round');
      svg.setAttribute('aria-hidden', 'true');
      var p = document.createElementNS(ns, 'path');
      p.setAttribute('d', ICONS[kind]);
      svg.appendChild(p);
      resIcon.appendChild(svg);
    }
    function showResult(kind, title, body, more, code, canBack) {
      formView.hidden = true;
      resultView.hidden = false;
      resultView.className = 'card result' + (kind === 'ok' ? ' ok' : kind === 'err' ? ' err' : '');
      setIcon(kind);
      resTitle.textContent = title;
      resCode.textContent = code || '';
      resCode.hidden = !code;
      resText.textContent = body || '';
      resMore.textContent = more || '';
      download.hidden = true;
      again.hidden = !canBack;
      resTitle.focus();
    }

    // Waits for the TV's answer to request id; onState gets ready,
    // imported, declined or failed (with the TV's message).
    function poll(id, onState) {
      var stopAt = Date.now() + 20 * 60 * 1000;
      var misses = 0;
      function tick() {
        if (Date.now() > stopAt) {
          showResult('err', 'Still waiting for the TV', 'Answer the question on the TV, then try again.', '', '', true);
          return;
        }
        fetch(location.pathname + '/status?id=' + encodeURIComponent(id), {
          headers: { Accept: 'application/json' },
          credentials: 'same-origin',
          cache: 'no-store'
        })
          .then(function (r) {
            if (r.status === 410) throw new Error('closed');
            return r.json();
          })
          .then(function (j) {
            misses = 0;
            if (j.state === 'waiting') setTimeout(tick, 1500);
            else onState(j.state, j.message || '');
          })
          .catch(function () {
            if (++misses >= 3) {
              showResult('err', 'Back up with phone is closed', closedText, '', '', false);
              return;
            }
            setTimeout(tick, 2000);
          });
      }
      setTimeout(tick, 1200);
    }
    function failed(x, el) {
      if (x.r.status === 410) {
        showResult('err', 'Back up with phone is closed', closedText, '', '', false);
        return;
      }
      err(el, x.j.message || 'The TV refused it (error ' + x.r.status + ').');
    }
    var unreachable =
      'Couldn’t reach the TV. Check that Back up with phone is still open on the TV and that this phone is on the same Wi-Fi.';

    form.addEventListener('submit', function (e) {
      e.preventDefault();
      err(backupErr, '');
      if (!tvKey) return err(backupErr, keyProblem);
      if (chars(pass1.value) < MIN) return err(backupErr, 'Use a passphrase of at least ' + MIN + ' characters.');
      if (pass1.value !== pass2.value) return err(backupErr, 'The two passphrases differ.');
      var req;
      try {
        req = sealed({ action: 'backup', passphrase: pass1.value });
      } catch (x) {
        return err(backupErr, 'This browser couldn’t encrypt the passphrase. Update it, or try another browser.');
      }
      make.disabled = true;
      send(req.body).then(
        function (x) {
          make.disabled = false;
          if (!x.r.ok || !x.j.ok) return failed(x, backupErr);
          pass1.value = pass2.value = '';
          // Back returns to this form: its hint and Show button must match
          // the now empty fields.
          checkPass();
          showPass(false);
          showResult(
            'wait',
            'Now look at your TV',
            'Check that the TV shows this code, then choose Allow on the TV.',
            'If the code is different, choose Don’t allow: someone else asked.',
            req.code,
            false
          );
          poll(x.j.id, function (state, message) {
            if (state === 'ready') {
              showResult(
                'ok',
                'Your backup is ready',
                'Save the file somewhere safe, such as your files or a password manager. It opens only with your passphrase.',
                'The file name ends in .age. You can also open it on a computer with the age tool.',
                '',
                true
              );
              download.href = location.pathname + '/backup?id=' + encodeURIComponent(x.j.id);
              download.hidden = false;
            } else if (state === 'declined') {
              showResult('err', 'No backup made', 'Don’t allow was chosen on the TV.', '', '', true);
            } else {
              showResult('err', 'The TV couldn’t make the backup', message, '', '', true);
            }
          });
        },
        function () {
          make.disabled = false;
          err(backupErr, unreachable);
        }
      );
    });

    rfile.addEventListener('change', function () {
      fileB64 = '';
      var f = rfile.files && rfile.files[0];
      rdrop.className = 'drop';
      rfileTitle.textContent = f ? f.name : 'Choose the backup file';
      rfileSub.textContent = 'A .age file from TV Router';
      if (!f) return;
      if (f.size > MAX_FILE || f.size === 0) {
        rdrop.className = 'drop bad';
        rfileSub.textContent = 'This isn’t a TV Router backup (wrong size).';
        return;
      }
      var rd = new FileReader();
      rd.onload = function () {
        fileB64 = bytesToB64(new Uint8Array(rd.result));
        rdrop.className = 'drop has';
        rfileSub.textContent = 'Ready to send';
      };
      rd.onerror = function () {
        rdrop.className = 'drop bad';
        rfileSub.textContent = 'Couldn’t read this file.';
      };
      rd.readAsArrayBuffer(f);
    });

    restoreForm.addEventListener('submit', function (e) {
      e.preventDefault();
      err(restoreErr, '');
      if (!tvKey) return err(restoreErr, keyProblem);
      if (!fileB64) return err(restoreErr, 'Choose the backup file.');
      if (!rpass.value) return err(restoreErr, 'Type the backup’s passphrase.');
      var req;
      try {
        req = sealed({ action: 'restore', passphrase: rpass.value, file: fileB64 });
      } catch (x) {
        return err(restoreErr, 'This browser couldn’t encrypt the passphrase. Update it, or try another browser.');
      }
      restoreBtn.disabled = true;
      restoreBtn.textContent = 'Checking…';
      send(req.body).then(
        function (x) {
          restoreBtn.disabled = false;
          restoreBtn.textContent = 'Send to TV';
          if (!x.r.ok || !x.j.ok) return failed(x, restoreErr);
          rpass.value = '';
          showResult(
            'wait',
            'Now look at your TV',
            'Choose Restore on the TV to replace its setup with this backup.',
            'Nothing changes until you do.',
            '',
            false
          );
          poll(x.j.id, function (state, message) {
            if (state === 'imported') {
              showResult('ok', 'Backup restored', message, '', '', true);
            } else if (state === 'declined') {
              showResult('err', 'Not restored', 'Don’t restore was chosen on the TV.', '', '', true);
            } else {
              showResult('err', 'The TV couldn’t restore it', message, '', '', true);
            }
          });
        },
        function () {
          restoreBtn.disabled = false;
          restoreBtn.textContent = 'Send to TV';
          err(restoreErr, unreachable);
        }
      );
    });

    again.addEventListener('click', function () {
      resultView.hidden = true;
      formView.hidden = false;
      window.scrollTo(0, 0);
    });
  }
})();
