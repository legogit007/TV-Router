// Test driver for phonesend_test.go: runs the phone page's own scripts in
// Node, the way a browser would, so the Go tests can check that the TV opens
// what the page seals. Reads one JSON request on stdin, prints one JSON
// answer on stdout.
//
//   {"mode":"bundle","bundle":"<js>","key":"<b64url>","info":"…","msg":"…"}
//     → {"sealed":"<base64>"}: phoneCrypto.seal alone.
//   {"mode":"page","scripts":["<js>",…],"key":"<b64url>","hash":"#h=…",
//    "backup":false,"crypto":true,"cc":"GB","conf":"…","pass":"…"}
//     → {"sealed","error","code","title","sub","warn"}: the page filled in and
//     submitted, with what it said about the config.
import { webcrypto } from 'node:crypto';
import { readFileSync } from 'node:fs';
import vm from 'node:vm';

const req = JSON.parse(readFileSync(0, 'utf8'));

// The scripts run in their own realm; random bytes are written straight
// into that realm's buffer.
function getRandomValues(a) {
  webcrypto.getRandomValues(new Uint8Array(a.buffer, a.byteOffset, a.byteLength));
  return a;
}

function newContext(extra) {
  const ctx = Object.assign(
    {
      TextEncoder,
      TextDecoder,
      atob,
      btoa,
      crypto: { getRandomValues },
      setTimeout: () => 0,
      clearTimeout: () => {}
    },
    extra
  );
  ctx.window = ctx.self = ctx;
  return vm.createContext(ctx);
}

const b64 = (u8) => Buffer.from(u8.buffer, u8.byteOffset, u8.byteLength).toString('base64');

if (req.mode === 'bundle') {
  const ctx = newContext({ key: req.key, info: req.info, msg: req.msg });
  vm.runInContext(req.bundle, ctx);
  const out = vm.runInContext(
    `(function () {
      var e = new TextEncoder();
      var s = key.replace(/-/g, '+').replace(/_/g, '/');
      var bin = atob(s + '===='.slice(s.length % 4 || 4)), k = new Uint8Array(bin.length);
      for (var i = 0; i < bin.length; i++) k[i] = bin.charCodeAt(i);
      return phoneCrypto.seal(k, e.encode(info), e.encode(msg));
    })()`,
    ctx
  );
  process.stdout.write(JSON.stringify({ sealed: b64(out) }));
} else {
  // Just enough DOM for page.js: elements by id, made on first use.
  const byId = {};
  const body = makeEl('body');
  function makeEl(tag) {
    return {
      tagName: tag.toUpperCase(),
      id: '',
      attrs: {},
      listeners: {},
      children: [],
      parentNode: null,
      hidden: false,
      disabled: false,
      value: '',
      textContent: '',
      className: '',
      type: '',
      getAttribute(n) {
        return Object.hasOwn(this.attrs, n) ? this.attrs[n] : null;
      },
      setAttribute(n, v) {
        this.attrs[n] = String(v);
      },
      addEventListener(t, f) {
        (this.listeners[t] ||= []).push(f);
      },
      fire(t) {
        for (const f of this.listeners[t] || []) f.call(this, { preventDefault() {} });
      },
      appendChild(c) {
        this.children.push(c);
        c.parentNode = this;
        return c;
      },
      removeChild(c) {
        this.children.splice(this.children.indexOf(c), 1);
        return c;
      },
      replaceChild(n, o) {
        this.children[this.children.indexOf(o)] = n;
        n.parentNode = this;
        if (n.id) byId[n.id] = n;
        return o;
      },
      get firstChild() {
        return this.children[0] || null;
      },
      focus() {},
      scrollIntoView() {}
    };
  }
  const document = {
    getElementById(id) {
      if (!byId[id]) {
        const e = makeEl('div');
        e.id = id;
        body.appendChild(e);
        byId[id] = e;
      }
      return byId[id];
    },
    createElement: makeEl,
    createElementNS: (ns, tag) => makeEl(tag)
  };
  const app = document.getElementById('app');
  app.attrs['data-key'] = req.key;
  app.attrs['data-known'] = '';
  if (req.backup) app.attrs['data-mode'] = 'backup';

  class FormData {
    constructor() {
      this.fields = {};
    }
    append(k, v) {
      this.fields[k] = v;
    }
  }
  let posted = null;
  function fetch(url, opts) {
    if (opts && opts.method === 'POST') posted = opts.body.fields;
    return Promise.resolve({
      ok: true,
      status: 200,
      json: () => Promise.resolve({ ok: true, id: 1, state: 'waiting' })
    });
  }

  const ctx = newContext({
    document,
    location: { hash: req.hash || '', pathname: '/code' },
    navigator: { language: 'en' },
    fetch,
    FormData,
    scrollTo() {}
  });
  if (!req.crypto) ctx.crypto = {};
  for (const s of req.scripts) vm.runInContext(s, ctx);

  let errEl;
  if (req.backup) {
    byId.pass1.value = byId.pass2.value = req.pass;
    errEl = byId['backup-err'];
    byId['backup-form'].fire('submit');
  } else {
    byId.text.value = req.conf;
    byId.text.fire('input');
    byId.cc.value = req.cc;
    errEl = byId['form-err'];
    byId.form.fire('submit');
  }
  // Let the page's fetch().then chain run.
  for (let i = 0; i < 10; i++) await new Promise((r) => setImmediate(r));
  process.stdout.write(
    JSON.stringify({
      sealed: posted ? posted.sealed || '' : '',
      error: errEl ? errEl.textContent : '',
      code: byId['res-code'] ? byId['res-code'].textContent : '',
      title: byId['file-title'] ? byId['file-title'].textContent : '',
      sub: byId['file-sub'] ? byId['file-sub'].textContent : '',
      warn: byId['socks-warn'] && !byId['socks-warn'].hidden ? 'shown' : ''
    })
  );
}
