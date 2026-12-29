'use strict';

// Service worker that decrypts the encrypted Robot.web archive in memory.
// The AES key is received from the gate page only after a correct password
// and is kept only in memory; it is never stored or written to disk.

let dataKey = null;
let archivePromise = null;
let archiveData = null;
let archiveFiles = null;
const manualCache = new Map(); // dešifrované manuály (napr. PDF) len v pamäti

function clearState() {
  if (dataKey) dataKey.fill(0);
  dataKey = null;
  archivePromise = null;
  archiveData = null;
  archiveFiles = null;
  manualCache.clear();
}

async function loadArchive(key) {
  const url = new URL('data/site.bin', self.registration.scope).href;
  const resp = await fetch(url, { cache: 'no-store' });
  if (!resp.ok) throw new Error('Archive HTTP ' + resp.status);

  const blob = new Uint8Array(await resp.arrayBuffer());
  if (blob.length < 29) throw new Error('Archive too short');
  const iv = blob.subarray(0, 12);
  const ciphertext = blob.subarray(12);

  const cryptoKey = await crypto.subtle.importKey(
    'raw', key, { name: 'AES-GCM' }, false, ['decrypt']
  );
  const plain = new Uint8Array(await crypto.subtle.decrypt(
    { name: 'AES-GCM', iv }, cryptoKey, ciphertext
  ));
  if (plain.length < 4) throw new Error('Archive has no header');

  const view = new DataView(plain.buffer, plain.byteOffset, plain.byteLength);
  const headerLength = view.getUint32(0, false);
  if (headerLength === 0 || 4 + headerLength > plain.length) {
    throw new Error('Invalid archive header');
  }
  const header = JSON.parse(
    new TextDecoder().decode(plain.subarray(4, 4 + headerLength))
  );
  if (!header || typeof header.files !== 'object' || header.files === null) {
    throw new Error('Invalid archive manifest');
  }

  archiveData = plain.subarray(4 + headerLength);
  archiveFiles = header.files;
}

self.addEventListener('install', () => {
  self.skipWaiting();
});

self.addEventListener('activate', (event) => {
  event.waitUntil(self.clients.claim());
});

self.addEventListener('message', (event) => {
  const msg = event.data || {};
  const port = event.ports && event.ports[0];

  if (msg.type === 'set-key') {
    let bytes;
    try {
      bytes = new Uint8Array(msg.key);
      if (bytes.length !== 32) throw new Error('Invalid key length');
    } catch (err) {
      if (port) port.postMessage({ ok: false, error: String(err) });
      return;
    }

    clearState();
    dataKey = bytes;
    archivePromise = loadArchive(dataKey);
    const promise = archivePromise
      .then(() => {
        if (port) port.postMessage({ ok: true });
      })
      .catch((err) => {
        clearState();
        if (port) port.postMessage({ ok: false, error: String(err) });
      });
    event.waitUntil(promise);
    return;
  }

  if (msg.type === 'clear-key') {
    clearState();
    if (port) port.postMessage({ ok: true });
  }
});

function lockedResponse() {
  return new Response('Locked', {
    status: 403,
    headers: { 'Content-Type': 'text/plain; charset=utf-8', 'Cache-Control': 'no-store' }
  });
}

async function serveFile(relPath) {
  if (!dataKey || !archivePromise) return lockedResponse();
  try {
    await archivePromise;
  } catch (err) {
    return new Response('Unavailable', {
      status: 500,
      headers: { 'Content-Type': 'text/plain; charset=utf-8', 'Cache-Control': 'no-store' }
    });
  }
  if (!archiveData || !archiveFiles) return lockedResponse();
  const entry = archiveFiles[relPath];
  if (!entry) {
    return new Response('Not found', {
      status: 404,
      headers: { 'Content-Type': 'text/plain; charset=utf-8', 'Cache-Control': 'no-store' }
    });
  }
  const body = archiveData.subarray(entry.off, entry.off + entry.len);
  return new Response(body, {
    status: 200,
    headers: {
      'Content-Type': entry.type || 'application/octet-stream',
      'Content-Length': String(entry.len),
      'Cache-Control': 'no-store',
      'X-Content-Type-Options': 'nosniff'
    }
  });
}

async function serveManual(relPath) {
  if (!dataKey) return lockedResponse();
  try {
    let plain = manualCache.get(relPath);
    if (!plain) {
      const encoded = relPath.split('/').map(encodeURIComponent).join('/');
      const url = new URL('data/manuals/' + encoded + '.bin', self.registration.scope).href;
      const resp = await fetch(url, { cache: 'no-store' });
      if (resp.status === 404) {
        return new Response('Not found', {
          status: 404,
          headers: { 'Content-Type': 'text/plain; charset=utf-8', 'Cache-Control': 'no-store' }
        });
      }
      if (!resp.ok) throw new Error('Manual HTTP ' + resp.status);
      const blob = new Uint8Array(await resp.arrayBuffer());
      if (blob.length < 29) throw new Error('Manual too short');
      const iv = blob.subarray(0, 12);
      const ciphertext = blob.subarray(12);
      const cryptoKey = await crypto.subtle.importKey(
        'raw', dataKey, { name: 'AES-GCM' }, false, ['decrypt']
      );
      plain = new Uint8Array(await crypto.subtle.decrypt(
        { name: 'AES-GCM', iv }, cryptoKey, ciphertext
      ));
      manualCache.set(relPath, plain);
    }
    const type = relPath.toLowerCase().endsWith('.pdf')
      ? 'application/pdf'
      : 'application/octet-stream';
    return new Response(plain, {
      status: 200,
      headers: {
        'Content-Type': type,
        'Content-Length': String(plain.length),
        'Cache-Control': 'no-store',
        'X-Content-Type-Options': 'nosniff'
      }
    });
  } catch (err) {
    return new Response('Unavailable', {
      status: 500,
      headers: { 'Content-Type': 'text/plain; charset=utf-8', 'Cache-Control': 'no-store' }
    });
  }
}

self.addEventListener('fetch', (event) => {
  const req = event.request;
  if (req.method !== 'GET') return;

  const url = new URL(req.url);
  const scopeUrl = new URL(self.registration.scope);
  if (url.origin !== scopeUrl.origin) return;

  const manualPrefix = scopeUrl.pathname + 'app/manuals/';
  if (url.pathname.startsWith(manualPrefix)) {
    let manualPath;
    try {
      manualPath = decodeURIComponent(url.pathname.slice(manualPrefix.length));
    } catch (err) {
      return;
    }
    if (!manualPath || manualPath.includes('..')) return;
    event.respondWith(serveManual(manualPath));
    return;
  }

  const prefix = scopeUrl.pathname + 'app/';
  if (!url.pathname.startsWith(prefix)) return;

  let relPath;
  try {
    relPath = decodeURIComponent(url.pathname.slice(prefix.length));
  } catch (err) {
    return;
  }
  if (!relPath || relPath.includes('..')) return;
  event.respondWith(serveFile(relPath));
});
