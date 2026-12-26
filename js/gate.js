'use strict';

(() => {
  // ---------------------------------------------------------------------------
  //  Password protection: the actual page content is never in index.html.
  //  It is stored as AES-256-GCM ciphertext and can only be decrypted with the
  //  data key, which is wrapped with a key derived from the password (PBKDF2).
  //  Only wrapped keys and salts are stored; plaintext passwords are never saved.
  //  A password changed in admin mode is saved to localStorage of this browser
  //  (static hosting has no server), always only as a new wrapped data key.
  // ---------------------------------------------------------------------------
  const VAULT = window.__HESLO_VAULT__;
  const ITER = 210000;
  const STORE_KEY = 'heslo.web.v1';
  const MAX_TRIES = 5;
  const COOLDOWN_MS = 5000;
  const MAX_LEN = 64;
  const FINE_POINTER = window.matchMedia('(hover: hover) and (pointer: fine)').matches;

  // ---------- DOM ----------
  const gate = document.getElementById('gate');
  const gateBox = document.getElementById('gateBox');
  const brandMark = document.getElementById('brandMark');
  const displayEl = document.getElementById('display');
  const pwInput = document.getElementById('pwInput');
  const msgEl = document.getElementById('gateMsg');
  const titleEl = document.getElementById('gateTitle');
  const subEl = document.getElementById('gateSub');
  const keyboardEl = document.getElementById('keyboard');
  const btnKeyboard = document.getElementById('btnKeyboard');
  const btnSecondary = document.getElementById('btnSecondary');
  const btnPrimary = document.getElementById('btnPrimary');
  const pageEl = document.getElementById('page');
  const pageFrame = document.getElementById('pageFrame');
  const btnLock = document.getElementById('btnLock');

  // ---------- state ----------
  let mode = 'entry';       // entry | admin | new | confirm
  let newPassword = '';     // new password during a change
  let adminDataKey = null;  // unwrapped data key while in the admin flow
  let busy = false;
  let shiftOn = false;
  let keyboardOpen = false;
  let fails = 0;
  let lockUntil = 0;
  let cdTimer = 0;
  let unlocking = false;
  let pressTimer = 0;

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
  // Returns the raw 32-byte data key if the password is correct, otherwise null.
  async function unwrapDataKey(password, record) {
    if (!validRecord(record)) return null;
    try {
      const kekBytes = await deriveKek(password, record.salt, record.iter);
      const kek = await crypto.subtle.importKey(
        'raw', kekBytes, { name: 'AES-GCM' }, false, ['decrypt']
      );
      kekBytes.fill(0);
      const raw = new Uint8Array(await crypto.subtle.decrypt(
        { name: 'AES-GCM', iv: b64ToBytes(record.iv) },
        kek,
        b64ToBytes(record.wrapped)
      ));
      return raw.length === 32 ? raw : null;
    } catch (e) {
      return null;
    }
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
  function getEntryRecord() {
    try {
      const raw = localStorage.getItem(STORE_KEY);
      if (raw) {
        const r = JSON.parse(raw);
        if (validRecord(r)) return r;
      }
    } catch (e) { /* localStorage unavailable - use the default password */ }
    return VAULT ? VAULT.entry : null;
  }
  async function saveEntryPassword(pw, dataKeyRaw) {
    try {
      const record = await wrapDataKey(pw, dataKeyRaw);
      localStorage.setItem(STORE_KEY, JSON.stringify(record));
      return true;
    } catch (e) {
      return false;
    }
  }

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

  function setKeyboard(open) {
    keyboardOpen = !!open;
    keyboardEl.classList.toggle('open', keyboardOpen);
    btnKeyboard.classList.toggle('on', keyboardOpen);
    btnKeyboard.setAttribute('aria-expanded', keyboardOpen ? 'true' : 'false');
    const label = keyboardOpen ? 'Hide keyboard' : 'Show keyboard';
    btnKeyboard.setAttribute('aria-label', label);
    btnKeyboard.title = label;
  }
  function toggleKeyboard() {
    setKeyboard(!keyboardOpen);
  }
  btnKeyboard.addEventListener('click', toggleKeyboard);

  function updateShift() {
    for (const b of keyboardEl.querySelectorAll('button[data-k]')) {
      const k = b.dataset.k;
      b.textContent = (shiftOn && /^[a-z]$/.test(k)) ? k.toUpperCase() : k;
    }
    const sh = keyboardEl.querySelector('button[data-act="shift"]');
    if (sh) sh.classList.toggle('on', shiftOn);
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

  // ---------- input helpers ----------
  function focusInput() {
    if (FINE_POINTER) pwInput.focus({ preventScroll: true });
  }
  function syncInputDisplay() {
    displayEl.classList.toggle('filled', pwInput.value.length > 0);
  }
  function clearInput() {
    pwInput.value = '';
    syncInputDisplay();
  }
  function pushChar(ch) {
    if (busy || pwInput.value.length >= MAX_LEN) return;
    pwInput.value += ch;
    if (msgEl.classList.contains('error')) setMsg('');
    syncInputDisplay();
  }
  function backspace() {
    if (busy || !pwInput.value) return;
    pwInput.value = pwInput.value.slice(0, -1);
    syncInputDisplay();
  }

  pwInput.addEventListener('input', () => {
    if (busy) return;
    if (pwInput.value.length > MAX_LEN) pwInput.value = pwInput.value.slice(0, MAX_LEN);
    if (msgEl.classList.contains('error')) setMsg('');
    syncInputDisplay();
  });
  pwInput.addEventListener('keydown', (e) => {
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
      submit();
    } else if (e.key === 'Escape') {
      e.preventDefault();
      handleEscape();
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
      title: 'Admin',
      sub: 'Enter admin password',
      sec: 'Back',
      pri: 'Continue'
    },
    new: {
      title: 'Change password',
      sub: 'Enter new password',
      sec: 'Cancel',
      pri: 'Next'
    },
    confirm: {
      title: 'Confirm password',
      sub: 'Re-enter the new password',
      sec: 'Back',
      pri: 'Save'
    }
  };
  function setMode(m) {
    mode = m;
    const cfg = MODES[m];
    titleEl.textContent = cfg.title;
    subEl.textContent = cfg.sub;
    subEl.hidden = !cfg.sub;
    btnSecondary.hidden = (m === 'entry');
    btnSecondary.textContent = cfg.sec;
    btnPrimary.textContent = cfg.pri;
    document.title = cfg.title;
    clearInput();
    setMsg('');
    shiftOn = false;
    updateShift();
  }
  function clearAdminKey() {
    if (adminDataKey) {
      adminDataKey.fill(0);
      adminDataKey = null;
    }
  }

  function enterAdmin() {
    if (busy) return;
    clearAdminKey();
    newPassword = '';
    setMode('admin');
    focusInput();
  }
  function handleEscape() {
    if (mode !== 'entry') {
      clearAdminKey();
      newPassword = '';
      setMode('entry');
    } else {
      clearInput();
      setMsg('');
    }
    focusInput();
  }

  // Admin access: press and hold the diamond mark, or Ctrl+Shift+A
  const cancelPress = () => {
    if (pressTimer) {
      clearTimeout(pressTimer);
      pressTimer = 0;
    }
  };
  brandMark.addEventListener('pointerdown', (e) => {
    if (busy) return;
    if (e.pointerType === 'mouse' && e.button !== 0) return;
    cancelPress();
    pressTimer = setTimeout(() => {
      pressTimer = 0;
      enterAdmin();
    }, 1200);
  });
  for (const ev of ['pointerup', 'pointercancel', 'pointerleave']) {
    brandMark.addEventListener(ev, cancelPress);
  }

  btnSecondary.addEventListener('click', () => {
    if (busy) return;
    if (mode === 'confirm') {
      newPassword = '';
      setMode('new');
    } else {
      clearAdminKey();
      newPassword = '';
      setMode('entry');
    }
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
    clearInput();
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
      clearInput();
      busy = true;
      btnPrimary.disabled = true;
      const raw = await unwrapDataKey(value, getEntryRecord());
      if (!raw) {
        busy = false;
        btnPrimary.disabled = false;
        fail('Wrong password.');
        return;
      }
      await bootClear;
      const swResult = await swRequest('set-key', raw).catch(() => null);
      raw.fill(0);
      busy = false;
      btnPrimary.disabled = false;
      if (!swResult || !swResult.ok) {
        setMsg('Failed to load the page.', 'error');
        focusInput();
        return;
      }
      fails = 0;
      unlock();
    } else if (mode === 'admin') {
      if (!pwInput.value) {
        setMsg('Enter admin password.', 'error');
        return;
      }
      const value = pwInput.value;
      clearInput();
      busy = true;
      btnPrimary.disabled = true;
      const raw = await unwrapDataKey(value, VAULT ? VAULT.admin : null);
      busy = false;
      btnPrimary.disabled = false;
      if (raw) {
        fails = 0;
        adminDataKey = raw;
        newPassword = '';
        setMode('new');
        focusInput();
      } else {
        fail('Wrong admin password.');
      }
    } else if (mode === 'new') {
      if (!pwInput.value) {
        setMsg('Password cannot be empty.', 'error');
        return;
      }
      newPassword = pwInput.value;
      setMode('confirm');
      focusInput();
    } else if (mode === 'confirm') {
      if (pwInput.value !== newPassword) {
        clearInput();
        shake();
        setMsg('Passwords do not match.', 'error');
        focusInput();
        return;
      }
      if (!adminDataKey) {
        clearInput();
        setMode('entry');
        setMsg('Session expired. Try again.', 'error');
        focusInput();
        return;
      }
      const value = pwInput.value;
      clearInput();
      busy = true;
      btnPrimary.disabled = true;
      const ok = await saveEntryPassword(value, adminDataKey);
      clearAdminKey();
      busy = false;
      btnPrimary.disabled = false;
      if (!ok) {
        setMsg('Failed to save the password.', 'error');
        focusInput();
        return;
      }
      newPassword = '';
      setMode('entry');
      setMsg('Password changed.', 'ok');
      focusInput();
    }
  }

  btnPrimary.addEventListener('click', submit);

  // Keep focus in the password input when clicking on-screen buttons with a mouse
  for (const el of [keyboardEl, btnKeyboard, btnPrimary, btnSecondary, btnLock]) {
    el.addEventListener('mousedown', (e) => e.preventDefault());
  }

  // ---------- physical keyboard ----------
  document.addEventListener('keydown', (e) => {
    if (!pageEl.classList.contains('hidden')) return;
    if (e.ctrlKey && e.shiftKey && (e.key.toLowerCase() === 'a' || e.code === 'KeyA')) {
      e.preventDefault();
      enterAdmin();
      return;
    }
    if (e.target === pwInput) return;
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
      clearInput();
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

  // ---------- unlock / lock ----------
  function unlock() {
    if (unlocking) return;
    unlocking = true;
    pageFrame.src = 'app/index.html?session=' + Date.now();
    gate.classList.add('leaving');
    setTimeout(() => {
      gate.classList.add('hidden');
      gate.classList.remove('leaving');
      pageEl.classList.remove('hidden');
      unlocking = false;
    }, 280);
  }
  function lockAgain() {
    pageEl.classList.add('hidden');
    pageFrame.src = 'about:blank';
    swRequest('clear-key').catch(() => {});
    gate.classList.remove('hidden');
    clearAdminKey();
    newPassword = '';
    fails = 0;
    clearInterval(cdTimer);
    cdTimer = 0;
    setMode('entry');
    setKeyboard(false);
    focusInput();
  }
  btnLock.addEventListener('click', lockAgain);

  // ---------- start ----------
  pageFrame.src = 'about:blank';
  setMode('entry');
  setKeyboard(false);
  focusInput();
})();
