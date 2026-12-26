'use strict';

(() => {
  // ---------------------------------------------------------------------------
  //  Password hashing: no plaintext password is stored in the code, only
  //  PBKDF2-SHA256 fingerprints with a salt. A password change is saved to
  //  localStorage (on static hosting without a server it applies to this browser).
  // ---------------------------------------------------------------------------
  const ITER = 210000;
  const DEFAULT_ENTRY = {
    salt: 'ROydv/wSMXm3jebc1HmSHQ==',
    hash: 'e76XtN8qH2YjuKPZBl6NNfqxBqntHErTk1V9FrqkVIw=',
    iter: ITER
  };
  const ADMIN = {
    salt: 'V54xUh+YJHD8gvHxJnFYaw==',
    hash: 'DxGITDfMXbCpdf2JpiLQf8vVar8Tu3h4aNJZayoc2+c=',
    iter: ITER
  };
  const STORE_KEY = 'heslo.web.v1';
  const MAX_TRIES = 5;
  const COOLDOWN_MS = 5000;
  const MAX_LEN = 64;

  // ---------- DOM ----------
  const gate = document.getElementById('gate');
  const gateBox = document.getElementById('gateBox');
  const displayEl = document.getElementById('display');
  const dotsEl = document.getElementById('dots');
  const msgEl = document.getElementById('gateMsg');
  const titleEl = document.getElementById('gateTitle');
  const subEl = document.getElementById('gateSub');
  const keyboardEl = document.getElementById('keyboard');
  const btnKeyboard = document.getElementById('btnKeyboard');
  const btnSecondary = document.getElementById('btnSecondary');
  const btnPrimary = document.getElementById('btnPrimary');
  const pageEl = document.getElementById('page');
  const btnLock = document.getElementById('btnLock');

  // ---------- state ----------
  let mode = 'entry';       // entry | admin | new | confirm
  let buffer = '';          // currently typed password (never displayed)
  let newPassword = '';     // new password during a change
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
  async function derive(password, saltB64, iterations) {
    const key = await crypto.subtle.importKey(
      'raw', new TextEncoder().encode(password), 'PBKDF2', false, ['deriveBits']
    );
    const bits = await crypto.subtle.deriveBits(
      { name: 'PBKDF2', salt: b64ToBytes(saltB64), iterations, hash: 'SHA-256' }, key, 256
    );
    return new Uint8Array(bits);
  }
  function sameBytes(a, b) {
    if (!a || !b || a.length !== b.length) return false;
    let diff = 0;
    for (let i = 0; i < a.length; i++) diff |= a[i] ^ b[i];
    return diff === 0;
  }
  async function verify(password, record) {
    try {
      const derived = await derive(password, record.salt, record.iter);
      return sameBytes(derived, b64ToBytes(record.hash));
    } catch (e) {
      return false;
    }
  }
  function getEntryRecord() {
    try {
      const raw = localStorage.getItem(STORE_KEY);
      if (raw) {
        const r = JSON.parse(raw);
        if (r && typeof r.salt === 'string' && typeof r.hash === 'string' &&
            Number.isInteger(r.iter) && r.iter >= 10000) {
          return r;
        }
      }
    } catch (e) { /* localStorage unavailable - use the default password */ }
    return DEFAULT_ENTRY;
  }
  async function saveEntryPassword(pw) {
    try {
      const saltBytes = new Uint8Array(16);
      crypto.getRandomValues(saltBytes);
      const salt = bytesToB64(saltBytes);
      const derived = await derive(pw, salt, ITER);
      localStorage.setItem(STORE_KEY, JSON.stringify({
        salt, hash: bytesToB64(derived), iter: ITER
      }));
      return true;
    } catch (e) {
      return false;
    }
  }

  // ---------- keyboard (hidden behind the keyboard icon button) ----------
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
  btnKeyboard.addEventListener('click', (e) => {
    e.stopPropagation();
    toggleKeyboard();
  });
  displayEl.addEventListener('click', toggleKeyboard);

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

  // ---------- rendering ----------
  function renderDots() {
    dotsEl.textContent = buffer.length ? '●'.repeat(buffer.length) : '';
    displayEl.classList.toggle('filled', buffer.length > 0);
  }
  function setMsg(text, kind) {
    msgEl.textContent = text || '';
    msgEl.className = 'gateMsg' + (kind ? ' ' + kind : '');
  }
  function shake() {
    gateBox.classList.remove('shake');
    void gateBox.offsetWidth;
    gateBox.classList.add('shake');
  }
  function pushChar(ch) {
    if (busy || buffer.length >= MAX_LEN) return;
    buffer += ch;
    if (msgEl.classList.contains('error')) setMsg('');
    renderDots();
  }
  function backspace() {
    if (busy || !buffer) return;
    buffer = buffer.slice(0, -1);
    renderDots();
  }
  function clearBuffer() {
    buffer = '';
    renderDots();
  }

  // ---------- modes ----------
  const MODES = {
    entry: {
      title: 'Welcome',
      sub: '',
      sec: 'Admin',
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
    btnSecondary.textContent = cfg.sec;
    btnPrimary.textContent = cfg.pri;
    document.title = cfg.title;
    buffer = '';
    renderDots();
    setMsg('');
    shiftOn = false;
    updateShift();
  }

  btnSecondary.addEventListener('click', () => {
    if (busy) return;
    if (mode === 'entry') {
      newPassword = '';
      setMode('admin');
    } else if (mode === 'confirm') {
      newPassword = '';
      setMode('new');
    } else {
      newPassword = '';
      setMode('entry');
    }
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
    clearBuffer();
    shake();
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
      if (!buffer) {
        setMsg('Enter password.', 'error');
        return;
      }
      busy = true;
      btnPrimary.disabled = true;
      const ok = await verify(buffer, getEntryRecord());
      busy = false;
      btnPrimary.disabled = false;
      if (ok) {
        fails = 0;
        clearBuffer();
        unlock();
      } else {
        fail('Wrong password.');
      }
    } else if (mode === 'admin') {
      if (!buffer) {
        setMsg('Enter admin password.', 'error');
        return;
      }
      busy = true;
      btnPrimary.disabled = true;
      const ok = await verify(buffer, ADMIN);
      busy = false;
      btnPrimary.disabled = false;
      if (ok) {
        fails = 0;
        newPassword = '';
        setMode('new');
      } else {
        fail('Wrong admin password.');
      }
    } else if (mode === 'new') {
      if (!buffer) {
        setMsg('Password cannot be empty.', 'error');
        return;
      }
      newPassword = buffer;
      setMode('confirm');
    } else if (mode === 'confirm') {
      if (buffer !== newPassword) {
        clearBuffer();
        shake();
        setMsg('Passwords do not match.', 'error');
        return;
      }
      busy = true;
      btnPrimary.disabled = true;
      const ok = await saveEntryPassword(buffer);
      busy = false;
      btnPrimary.disabled = false;
      if (!ok) {
        setMsg('Failed to save the password.', 'error');
        return;
      }
      newPassword = '';
      setMode('entry');
      setMsg('Password changed.', 'ok');
    }
  }

  btnPrimary.addEventListener('click', submit);

  // ---------- physical keyboard ----------
  document.addEventListener('keydown', (e) => {
    if (!pageEl.classList.contains('hidden')) return;
    if (busy) return;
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
      clearBuffer();
      setMsg('');
      return;
    }
    if (e.key === 'Escape') {
      e.preventDefault();
      if (mode !== 'entry') {
        newPassword = '';
        setMode('entry');
      } else {
        clearBuffer();
        setMsg('');
      }
      return;
    }
    if (e.key.length === 1) {
      e.preventDefault();
      pushChar(e.key);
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
    gate.classList.remove('hidden');
    newPassword = '';
    fails = 0;
    clearInterval(cdTimer);
    cdTimer = 0;
    setMode('entry');
    setKeyboard(false);
  }
  btnLock.addEventListener('click', lockAgain);

  // ---------- start ----------
  setMode('entry');
  setKeyboard(false);
})();
