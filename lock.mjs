// node lock.mjs lock <plain.html> <page.html>    encrypt a page
// node lock.mjs unlock <page.html> <plain.html>  recover it for editing
// Set PAGE_PASSWORD in the environment. Never commit it or an unencrypted page.
import fs from 'node:fs';
import { webcrypto as c } from 'node:crypto';
const ITER = 600000;
const b64 = x => Buffer.from(x).toString('base64');
const [mode, src, dst] = process.argv.slice(2);
const pw = (process.env.PAGE_PASSWORD || '').trim().toLowerCase();
if (!pw || !['lock', 'unlock'].includes(mode) || !src || !dst) { console.error('See usage at top of file'); process.exit(1); }
async function key(salt, iter) {
  const k = await c.subtle.importKey('raw', new TextEncoder().encode(pw), 'PBKDF2', false, ['deriveKey']);
  return c.subtle.deriveKey({ name: 'PBKDF2', hash: 'SHA-256', salt, iterations: iter }, k, { name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);
}
if (mode === 'lock') {
  const salt = c.getRandomValues(new Uint8Array(16)), iv = c.getRandomValues(new Uint8Array(12));
  const ct = await c.subtle.encrypt({ name: 'AES-GCM', iv }, await key(salt, ITER), fs.readFileSync(src));
  const data = JSON.stringify({ i: ITER, s: b64(salt), v: b64(iv), d: b64(ct) });
  fs.writeFileSync(dst, fs.readFileSync(new URL('./shell.html', import.meta.url), 'utf8').replace('__DATA__', () => data));
} else {
  const p = JSON.parse(fs.readFileSync(src, 'utf8').match(/<script id="data"[^>]*>(.*?)<\/script>/s)[1]);
  const u = x => Buffer.from(x, 'base64');
  fs.writeFileSync(dst, Buffer.from(await c.subtle.decrypt({ name: 'AES-GCM', iv: u(p.v) }, await key(u(p.s), p.i), u(p.d))));
}
