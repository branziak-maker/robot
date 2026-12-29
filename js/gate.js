'use strict';

(() => {
  // ---------------------------------------------------------------------------
  //  Password protection: the actual page content is never in index.html.
  //  It is stored as an AES-256-GCM ciphertext archive and can only be decrypted
  //  with the data key, which is wrapped with a key derived from the password
  //  (PBKDF2). Plaintext passwords are never stored.
  //  Entering the admin password opens the change-password form with two new
  //  textboxes; saving rewraps the data key and commits the new vault.js to
  //  GitHub, so the new password is valid in every browser after Pages deploys.
  // ---------------------------------------------------------------------------
  const VAULT = window.__HESLO_VAULT__;
  const ITER = 210000;
  const OLD_STORE_KEY = 'heslo.web.v1'; // staré heslo len v tomto prehliadači (už sa nepoužíva)
  const REPO = 'branziak-maker/robot';
  const BRANCH = 'main';
  const PAGES_VAULT_URL = 'https://branziak-maker.github.io/robot/js/vault.js';
  const MAX_TRIES = 5;
  const COOLDOWN_MS = 5000;
  const MAX_LEN = 64;
  const FINE_POINTER = window.matchMedia('(hover: hover) and (pointer: fine)').matches;

  // ---------- DOM ----------
  const gate = document.getElementById('gate');
  const gateBox = document.getElementById('gateBox');
  const displayEl = document.getElementById('display');
  const pwInput = document.getElementById('pwInput');
  const entryFields = document.getElementById('entryFields');
  const adminFields = document.getElementById('adminFields');
  const newDisplay = document.getElementById('newDisplay');
  const newPw = document.getElementById('newPw');
  const confirmDisplay = document.getElementById('confirmDisplay');
  const confirmPw = document.getElementById('confirmPw');
  const msgEl = document.getElementById('gateMsg');
  const titleEl = document.getElementById('gateTitle');
  const subEl = document.getElementById('gateSub');
  const keyboardEl = document.getElementById('keyboard');
  const btnKeyboard = document.getElementById('btnKeyboard');
  const btnKeyboardAdmin = document.getElementById('btnKeyboardAdmin');
  const btnSecondary = document.getElementById('btnSecondary');
  const btnPrimary = document.getElementById('btnPrimary');
  const pageEl = document.getElementById('page');
  const pageFrame = document.getElementById('pageFrame');

  // ---------- state ----------
  let mode = 'entry';       // entry | admin
  let activeAdminField = 'new';
  let adminDataKey = null;  // unwrapped data key while in the admin change form
  let adminDeployToken = null; // GitHub token (decrypted with admin password) for saving vault.js
  let busy = false;
  let shiftOn = false;
  let keyboardOpen = false;
  let fails = 0;
  let lockUntil = 0;
  let cdTimer = 0;
  let unlocking = false;

  // ---------- crypto ----------
  function b64ToBytes(b64) {
    return Uint8Array.from(atob(b64), c => c.charCodeAt(0));
  }
  function bytesToB64(bytes) {
    return btoa(String.fromCharCode(...bytes));
  }
  function validRecord(rec) {
    return !!rec &&
      typeof rec.salt === 'string' &&
      typeof rec.iv === 'string' &&
      typeof rec.wrapped === 'string' &&
      Number.isInteger(rec.iter) && rec.iter >= 10000;
  }
  async function deriveKek(password, saltB64, iterations) {
    const baseKey = await crypto.subtle.importKey(
      'raw', new TextEncoder().encode(password), 'PBKDF2', false, ['deriveBits']
    );
    const bits = await crypto.subtle.deriveBits(
      { name: 'PBKDF2', salt: b64ToBytes(saltB64), iterations, hash: 'SHA-256' },
      baseKey, 256
    );
    return new Uint8Array(bits);
  }
  // Vráti odšifrované tajomstvo (ľubovoľná dĺžka), alebo null pri zlom hesle.
  async function unwrapSecret(password, record) {
    if (!validRecord(record)) return null;
    try {
      const kekBytes = await deriveKek(password, record.salt, record.iter);
      const kek = await crypto.subtle.importKey(
        'raw', kekBytes, { name: 'AES-GCM' }, false, ['decrypt']
      );
      kekBytes.fill(0);
      return new Uint8Array(await crypto.subtle.decrypt(
        { name: 'AES-GCM', iv: b64ToBytes(record.iv) },
        kek,
        b64ToBytes(record.wrapped)
      ));
    } catch (e) {
      return null;
    }
  }
  // Returns the raw 32-byte data key if the password is correct, otherwise null.
  async function unwrapDataKey(password, record) {
    const raw = await unwrapSecret(password, record);
    if (!raw) return null;
    if (raw.length === 32) return raw;
    raw.fill(0);
    return null;
  }
  async function wrapDataKey(password, dataKeyRaw) {
    const salt = new Uint8Array(16);
    const iv = new Uint8Array(12);
    crypto.getRandomValues(salt);
    crypto.getRandomValues(iv);
    const saltB64 = bytesToB64(salt);
    const kekBytes = await deriveKek(password, saltB64, ITER);
    const kek = await crypto.subtle.importKey(
      'raw', kekBytes, { name: 'AES-GCM' }, false, ['encrypt']
    );
    kekBytes.fill(0);
    const wrapped = await crypto.subtle.encrypt(
      { name: 'AES-GCM', iv }, kek, dataKeyRaw
    );
    return {
      salt: saltB64,
      iv: bytesToB64(iv),
      wrapped: bytesToB64(new Uint8Array(wrapped)),
      iter: ITER
    };
  }
  // Heslo sa vždy berie z vault.js na hostingu (žiadne miestne úložisko).
  function getEntryRecord() {
    return VAULT ? VAULT.entry : null;
  }

  // ---------- uloženie nového hesla na hosting (commit cez GitHub API) ----------
  function b64FromText(text) {
    const bytes = new TextEncoder().encode(text);
    let bin = '';
    for (let i = 0; i < bytes.length; i += 0x8000) {
      bin += String.fromCharCode.apply(null, bytes.subarray(i, i + 0x8000));
    }
    return btoa(bin);
  }
  function textFromB64(b64) {
    const raw = atob(String(b64 || '').replace(/\s+/g, ''));
    const bytes = new Uint8Array(raw.length);
    for (let i = 0; i < raw.length; i++) bytes[i] = raw.charCodeAt(i);
    return new TextDecoder().decode(bytes);
  }
  async function shortHash(text) {
    const buf = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(text));
    return Array.from(new Uint8Array(buf)).map(b => b.toString(16).padStart(2, '0')).join('').slice(0, 10);
  }
  async function ghRequest(path, token, opts) {
    const method = (opts && opts.method) || 'GET';
    const headers = {
      'Authorization': 'Bearer ' + token,
      'Accept': 'application/vnd.github+json',
      'X-GitHub-Api-Version': '2022-11-28'
    };
    if (opts && opts.body) headers['Content-Type'] = 'application/json';
    const res = await fetch('https://api.github.com/repos/' + REPO + path, {
      method,
      headers,
      body: opts && opts.body ? JSON.stringify(opts.body) : undefined,
      cache: 'no-store'
    });
    if (!res.ok) {
      let detail = '';
      try { detail = (await res.json()).message || ''; } catch (e) { }
      throw new Error('GitHub ' + res.status + (detail ? ': ' + detail : ''));
    }
    return res.json();
  }
  async function getRepoFile(path, token) {
    const data = await ghRequest('/contents/' + path + '?ref=' + BRANCH, token);
    return textFromB64(data.content);
  }
  async function publishEntryRecord(record, token) {
    if (!token) throw new Error('Missing deploy token');
    let lastErr = null;
    for (let attempt = 0; attempt < 3; attempt++) { // pri súbehu dvoch zmien skús znova
      try {
        const ref = await ghRequest('/git/ref/heads/' + BRANCH, token);
        const headSha = ref.object.sha;
        const headCommit = await ghRequest('/git/commits/' + headSha, token);
        const oldVault = await getRepoFile('js/vault.js', token);
        const oldIndex = await getRepoFile('index.html', token);
        const m = /window\.__HESLO_VAULT__\s*=\s*([\s\S]*);\s*$/.exec(oldVault);
        if (!m) throw new Error('Invalid vault.js');
        const vaultObj = JSON.parse(m[1]);
        vaultObj.entry = record;
        const newVault = 'window.__HESLO_VAULT__ = ' + JSON.stringify(vaultObj, null, 2) + ';\n';
        const hash = await shortHash(newVault);
        const newIndex = oldIndex.replace(/(["'])js\/vault\.js(?:\?[^"']*)?\1/g,
          (mm, q) => q + 'js/vault.js?v=' + hash + q);
        const vaultBlob = await ghRequest('/git/blobs', token, {
          method: 'POST', body: { content: b64FromText(newVault), encoding: 'base64' }
        });
        const indexBlob = await ghRequest('/git/blobs', token, {
          method: 'POST', body: { content: b64FromText(newIndex), encoding: 'base64' }
        });
        const tree = await ghRequest('/git/trees', token, {
          method: 'POST',
          body: {
            base_tree: headCommit.tree.sha,
            tree: [
              { path: 'js/vault.js', mode: '100644', type: 'blob', sha: vaultBlob.sha },
              { path: 'index.html', mode: '100644', type: 'blob', sha: indexBlob.sha }
            ]
          }
        });
        const commit = await ghRequest('/git/commits', token, {
          method: 'POST',
          body: { message: 'Change site password', tree: tree.sha, parents: [headSha] }
        });
        await ghRequest('/git/refs/heads/' + BRANCH, token, {
          method: 'PATCH', body: { sha: commit.sha, force: false }
        });
        return commit.sha;
      } catch (e) {
        lastErr = e;
        await new Promise(r => setTimeout(r, 400));
      }
    }
    throw lastErr || new Error('Publish failed');
  }
  async function hostedHasRecord(record) {
    try {
      const res = await fetch(PAGES_VAULT_URL + '?verify=' + Date.now(), { cache: 'no-store' });
      if (!res.ok) return false;
      const src = await res.text();
      const m = /window\.__HESLO_VAULT__\s*=\s*([\s\S]*);\s*$/.exec(src);
      if (!m) return false;
      const obj = JSON.parse(m[1]);
      return !!obj.entry && obj.entry.wrapped === record.wrapped;
    } catch (e) {
      return false;
    }
  }
  async function waitForHostedRecord(record, tries) {
    for (let i = 0; i < tries; i++) {
      if (await hostedHasRecord(record)) return true;
      await new Promise(r => setTimeout(r, 2500));
    }
    return false;
  }

  // ---------- service worker: decrypts and serves the protected app ----------
  let swReady = null;
  function ensureServiceWorker() {
    if (!('serviceWorker' in navigator)) {
      return Promise.reject(new Error('Service worker unavailable'));
    }
    if (!swReady) {
      swReady = navigator.serviceWorker
        .register('sw.js', { updateViaCache: 'none' })
        .then(() => navigator.serviceWorker.ready)
        .then(reg => {
          if (!reg.active) throw new Error('Service worker not active');
          return reg.active;
        })
        .catch(err => {
          swReady = null;
          throw err;
        });
    }
    return swReady;
  }
  function swRequest(type, keyBytes) {
    return ensureServiceWorker().then(sw => new Promise((resolve, reject) => {
      const channel = new MessageChannel();
      const timer = setTimeout(() => reject(new Error('Service worker timeout')), 30000);
      channel.port1.onmessage = (e) => {
        clearTimeout(timer);
        resolve(e.data);
      };
      const msg = { type };
      const transfer = [channel.port2];
      if (keyBytes) {
        const copy = keyBytes.slice();
        msg.key = copy.buffer;
        transfer.push(copy.buffer);
      }
      sw.postMessage(msg, transfer);
    }));
  }
  // A fresh gate page always starts locked: drop any key left in the worker.
  const bootClear = swRequest('clear-key').catch(() => {});

  // ---------- on-screen keyboard (hidden behind the keyboard icon button) ----------
  const LAYOUT = [
    ['1', '2', '3', '4', '5', '6', '7', '8', '9', '0'],
    ['q', 'w', 'e', 'r', 't', 'y', 'u', 'i', 'o', 'p'],
    ['a', 's', 'd', 'f', 'g', 'h', 'j', 'k', 'l'],
    ['shift', 'z', 'x', 'c', 'v', 'b', 'n', 'm', 'bs'],
    ['@', '.', '_', '-', '!', '?', '#', '*']
  ];
  function buildKeyboard() {
    for (const row of LAYOUT) {
      const rowEl = document.createElement('div');
      rowEl.className = 'krow';
      for (const k of row) {
        const b = document.createElement('button');
        b.type = 'button';
        if (k === 'shift') {
          b.className = 'key wide shift';
          b.dataset.act = 'shift';
          b.textContent = '⇧';
          b.setAttribute('aria-label', 'Shift');
        } else if (k === 'bs') {
          b.className = 'key wide';
          b.dataset.act = 'bs';
          b.textContent = '⌫';
          b.setAttribute('aria-label', 'Backspace');
        } else {
          b.className = 'key';
          b.dataset.k = k;
          b.textContent = k;
        }
        rowEl.appendChild(b);
      }
      keyboardEl.appendChild(rowEl);
    }
  }
  buildKeyboard();

  const kbdButtons = [btnKeyboard, btnKeyboardAdmin];
  function setKeyboard(open) {
    keyboardOpen = !!open;
    keyboardEl.classList.toggle('open', keyboardOpen);
    const label = keyboardOpen ? 'Hide keyboard' : 'Show keyboard';
    for (const b of kbdButtons) {
      b.classList.toggle('on', keyboardOpen);
      b.setAttribute('aria-expanded', keyboardOpen ? 'true' : 'false');
      b.setAttribute('aria-label', label);
      b.title = label;
    }
  }
  function toggleKeyboard() {
    setKeyboard(!keyboardOpen);
  }
  btnKeyboard.addEventListener('click', toggleKeyboard);
  btnKeyboardAdmin.addEventListener('click', toggleKeyboard);

  function updateShift() {
    for (const b of keyboardEl.querySelectorAll('button[data-k]')) {
      const k = b.dataset.k;
      b.textContent = (shiftOn && /^[a-z]$/.test(k)) ? k.toUpperCase() : k;
    }
    const sh = keyboardEl.querySelector('button[data-act="shift"]');
    if (sh) sh.classList.toggle('on', shiftOn);
  }

  // ---------- input helpers ----------
  const allInputs = [pwInput, newPw, confirmPw];
  function activeInput() {
    if (mode !== 'admin') return pwInput;
    return activeAdminField === 'confirm' ? confirmPw : newPw;
  }
  function focusInput() {
    if (FINE_POINTER) activeInput().focus({ preventScroll: true });
  }
  function syncInputDisplay() {
    displayEl.classList.toggle('filled', pwInput.value.length > 0);
    newDisplay.classList.toggle('filled', newPw.value.length > 0);
    confirmDisplay.classList.toggle('filled', confirmPw.value.length > 0);
  }
  function clearInputs() {
    for (const inp of allInputs) inp.value = '';
    syncInputDisplay();
  }
  function pushChar(ch) {
    const inp = activeInput();
    if (busy || inp.value.length >= MAX_LEN) return;
    inp.value += ch;
    if (msgEl.classList.contains('error')) setMsg('');
    syncInputDisplay();
  }
  function backspace() {
    const inp = activeInput();
    if (busy || !inp.value) return;
    inp.value = inp.value.slice(0, -1);
    syncInputDisplay();
  }
  function clearActiveInput() {
    const inp = activeInput();
    if (busy) return;
    inp.value = '';
    syncInputDisplay();
  }

  for (const inp of allInputs) {
    const markActive = () => {
      if (inp === newPw) activeAdminField = 'new';
      else if (inp === confirmPw) activeAdminField = 'confirm';
    };
    for (const ev of ['focus', 'pointerdown', 'mousedown', 'click', 'keydown', 'input']) {
      inp.addEventListener(ev, markActive);
    }
    inp.addEventListener('input', () => {
      if (busy) {
        inp.value = inp.value.slice(0, MAX_LEN);
        return;
      }
      if (inp.value.length > MAX_LEN) inp.value = inp.value.slice(0, MAX_LEN);
      if (msgEl.classList.contains('error')) setMsg('');
      syncInputDisplay();
    });
    inp.addEventListener('keydown', (e) => {
      if (busy) {
        if (e.key !== 'Tab') e.preventDefault();
        return;
      }
      if (e.ctrlKey || e.metaKey) {
        if (['a', 'c', 'x', 'v'].includes(e.key.toLowerCase())) e.preventDefault();
        return;
      }
      if (e.key === 'Enter') {
        e.preventDefault();
        if (mode === 'admin' && inp === newPw && newPw.value && !confirmPw.value) {
          activeAdminField = 'confirm';
          focusInput();
          return;
        }
        submit();
      } else if (e.key === 'Escape') {
        e.preventDefault();
        handleEscape();
      }
    });
  }

  // Keep focus in the active input when clicking on-screen buttons with a mouse
  for (const el of [keyboardEl, btnKeyboard, btnKeyboardAdmin, btnPrimary, btnSecondary]) {
    el.addEventListener('mousedown', (e) => e.preventDefault());
  }

  keyboardEl.addEventListener('click', (e) => {
    const b = e.target.closest('button');
    if (!b || busy) return;
    if (b.dataset.act === 'shift') {
      shiftOn = !shiftOn;
      updateShift();
      return;
    }
    if (b.dataset.act === 'bs') {
      backspace();
      return;
    }
    const k = b.dataset.k;
    if (k == null) return;
    pushChar((shiftOn && /^[a-z]$/.test(k)) ? k.toUpperCase() : k);
    if (shiftOn) {
      shiftOn = false;
      updateShift();
    }
  });

  // ---------- rendering ----------
  function setMsg(text, kind) {
    msgEl.textContent = text || '';
    msgEl.className = 'gateMsg' + (kind ? ' ' + kind : '');
  }
  function shake() {
    gateBox.classList.remove('shake');
    void gateBox.offsetWidth;
    gateBox.classList.add('shake');
  }

  // ---------- modes ----------
  const MODES = {
    entry: {
      title: 'Welcome',
      sub: '',
      sec: '',
      pri: 'Unlock'
    },
    admin: {
      title: 'Change password',
      sub: 'Set a new password for users',
      sec: 'Cancel',
      pri: 'Save'
    }
  };
  function setMode(m) {
    mode = m;
    const cfg = MODES[m];
    titleEl.textContent = cfg.title;
    subEl.textContent = cfg.sub;
    subEl.hidden = !cfg.sub;
    entryFields.hidden = (m !== 'entry');
    adminFields.hidden = (m !== 'admin');
    btnSecondary.hidden = (m === 'entry');
    btnSecondary.textContent = cfg.sec;
    btnPrimary.textContent = cfg.pri;
    document.title = cfg.title;
    clearInputs();
    setMsg('');
    shiftOn = false;
    updateShift();
  }
  function clearAdminKey() {
    if (adminDataKey) {
      adminDataKey.fill(0);
      adminDataKey = null;
    }
    adminDeployToken = null;
  }
  function enterAdminChange(dataKeyRaw, deployToken) {
    clearAdminKey();
    adminDataKey = dataKeyRaw;
    adminDeployToken = deployToken || null;
    activeAdminField = 'new';
    setMode('admin');
    focusInput();
  }
  function handleEscape() {
    if (mode === 'admin') {
      clearAdminKey();
      setMode('entry');
      focusInput();
    } else {
      clearInputs();
      setMsg('');
      focusInput();
    }
  }

  btnSecondary.addEventListener('click', () => {
    if (busy) return;
    clearAdminKey();
    setMode('entry');
    focusInput();
  });

  // ---------- cooldown after several failed attempts ----------
  function startCooldown() {
    clearInterval(cdTimer);
    const tick = () => {
      const left = Math.ceil((lockUntil - Date.now()) / 1000);
      if (left > 0) {
        setMsg('Too many attempts. Try again in ' + left + ' sec.', 'error');
      } else {
        clearInterval(cdTimer);
        cdTimer = 0;
        setMsg('');
      }
    };
    tick();
    cdTimer = setInterval(tick, 250);
  }
  function fail(text) {
    fails++;
    clearInputs();
    shake();
    focusInput();
    if (fails >= MAX_TRIES) {
      fails = 0;
      lockUntil = Date.now() + COOLDOWN_MS;
      startCooldown();
    } else {
      setMsg(text, 'error');
    }
  }

  // ---------- submit ----------
  async function submit() {
    if (busy) return;
    if (Date.now() < lockUntil) {
      shake();
      return;
    }
    if (mode === 'entry') {
      if (!pwInput.value) {
        setMsg('Enter password.', 'error');
        return;
      }
      const value = pwInput.value;
      pwInput.value = '';
      syncInputDisplay();
      busy = true;
      btnPrimary.disabled = true;

      const entryRaw = await unwrapDataKey(value, getEntryRecord());
      if (entryRaw) {
        await bootClear;
        const swResult = await swRequest('set-key', entryRaw).catch(() => null);
        entryRaw.fill(0);
        busy = false;
        btnPrimary.disabled = false;
        if (!swResult || !swResult.ok) {
          setMsg('Failed to load the page.', 'error');
          focusInput();
          return;
        }
        fails = 0;
        unlock();
        return;
      }

      // Not the user password: check whether it is the admin password.
      const adminRaw = await unwrapDataKey(value, VAULT ? VAULT.admin : null);
      let deployToken = null;
      if (adminRaw && VAULT && VAULT.deploy) {
        const tokenRaw = await unwrapSecret(value, VAULT.deploy);
        if (tokenRaw) {
          deployToken = new TextDecoder().decode(tokenRaw);
          tokenRaw.fill(0);
        }
      }
      busy = false;
      btnPrimary.disabled = false;
      if (adminRaw) {
        fails = 0;
        enterAdminChange(adminRaw, deployToken);
        return;
      }
      fail('Wrong password.');
      return;
    }

    if (mode === 'admin') {
      const v1 = newPw.value;
      const v2 = confirmPw.value;
      if (!v1) {
        activeAdminField = 'new';
        setMsg('Enter a new password.', 'error');
        focusInput();
        return;
      }
      if (!v2) {
        activeAdminField = 'confirm';
        setMsg('Confirm the new password.', 'error');
        focusInput();
        return;
      }
      if (v1 !== v2) {
        confirmPw.value = '';
        syncInputDisplay();
        activeAdminField = 'confirm';
        shake();
        setMsg('Passwords do not match.', 'error');
        focusInput();
        return;
      }
      if (!adminDataKey) {
        clearAdminKey();
        setMode('entry');
        setMsg('Session expired. Try again.', 'error');
        focusInput();
        return;
      }

      if (!adminDeployToken) {
        setMsg('Saving to hosting is not configured.', 'error');
        focusInput();
        return;
      }
      busy = true;
      btnPrimary.disabled = true;
      setMsg('Saving to hosting...', '');
      const sameAsAdmin = await unwrapDataKey(v1, VAULT ? VAULT.admin : null);
      if (sameAsAdmin) {
        sameAsAdmin.fill(0);
        busy = false;
        btnPrimary.disabled = false;
        newPw.value = '';
        confirmPw.value = '';
        syncInputDisplay();
        activeAdminField = 'new';
        setMsg('Choose a different password.', 'error');
        focusInput();
        return;
      }
      let record;
      try {
        record = await wrapDataKey(v1, adminDataKey);
        await publishEntryRecord(record, adminDeployToken);
      } catch (e) {
        busy = false;
        btnPrimary.disabled = false;
        newPw.value = '';
        confirmPw.value = '';
        syncInputDisplay();
        activeAdminField = 'new';
        setMsg('Failed to save the password on hosting.', 'error');
        focusInput();
        return;
      }
      VAULT.entry = record; // v tomto okne platí hneď, ostatné ho dostanú po nasadení
      setMsg('Waiting for hosting...', '');
      const live = await waitForHostedRecord(record, 24);
      clearAdminKey();
      busy = false;
      btnPrimary.disabled = false;
      setMode('entry');
      setMsg(live ? 'Password changed.' : 'Password saved; hosting is still updating.', 'ok');
      focusInput();
    }
  }

  btnPrimary.addEventListener('click', submit);

  // ---------- physical keyboard ----------
  document.addEventListener('keydown', (e) => {
    if (!pageEl.classList.contains('hidden')) return;
    if (e.target === pwInput || e.target === newPw || e.target === confirmPw) return;
    if (busy) return;
    const onButton = e.target instanceof Element && e.target.closest('button');
    if (onButton && (e.key === 'Enter' || e.key === ' ')) return;
    if (e.ctrlKey || e.metaKey || e.altKey) {
      if (['c', 'x', 'v', 'a', 's', 'u'].includes(e.key.toLowerCase())) e.preventDefault();
      return;
    }
    if (e.key === 'Enter') {
      e.preventDefault();
      submit();
      return;
    }
    if (e.key === 'Backspace') {
      e.preventDefault();
      backspace();
      return;
    }
    if (e.key === 'Delete') {
      e.preventDefault();
      clearActiveInput();
      setMsg('');
      return;
    }
    if (e.key === 'Escape') {
      e.preventDefault();
      handleEscape();
      return;
    }
    if (e.key.length === 1) {
      e.preventDefault();
      pushChar(e.key);
      focusInput();
    }
  });

  // Prevent copying / context menu on the login screen
  for (const ev of ['contextmenu', 'copy', 'cut', 'paste', 'dragstart', 'selectstart']) {
    document.addEventListener(ev, (e) => {
      if (!pageEl.classList.contains('hidden')) return;
      e.preventDefault();
    });
  }

  // ---------- unlock ----------
  function unlock() {
    if (unlocking) return;
    unlocking = true;
    const appUrl = 'app/index.html?session=' + Date.now();
    // Nahradenie namiesto pridania položky histórie: šípka späť v prehliadači
    // tak neodíde na prázdny skrytý rámček brány.
    try { pageFrame.contentWindow.location.replace(appUrl); }
    catch (e) { pageFrame.src = appUrl; }
    gate.classList.add('leaving');
    setTimeout(() => {
      gate.classList.add('hidden');
      gate.classList.remove('leaving');
      pageEl.classList.remove('hidden');
      unlocking = false;
    }, 280);
  }

  // ---------- start ----------
  // Staré heslo uložené len v tomto prehliadači odstráň; rozhoduje vault na hostingu.
  try { localStorage.removeItem(OLD_STORE_KEY); } catch (e) { }
  // Prázdny iframe je už about:blank; ďalšie nastavovanie src by pridalo históriu.
  setMode('entry');
  setKeyboard(false);
  focusInput();
})();
