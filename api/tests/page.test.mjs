// Static check of web/index.html against what the Worker (src/ + core/) can actually send.
// The page reads only `error` (as e.code) and the HTTP status from a failed call; it never reads other error fields.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync, readdirSync } from 'node:fs';
import { join } from 'node:path';
import { ROOT } from './helpers.mjs';

const page = readFileSync(join(ROOT, 'web/index.html'), 'utf8');
const sources = ['src', 'core'].flatMap((d) => readdirSync(join(ROOT, d)).filter((f) => f.endsWith('.js')).map((f) => readFileSync(join(ROOT, d, f), 'utf8'))).join('\n');
const emitted = new Set([...sources.matchAll(/'([a-z]+(?:_[a-z]+)+|forbidden|internal|unauthorized|not_found)'/g)].map((m) => m[1]));

test('every error code the page tests for is one the Worker can send', () => {
  const codes = [...page.matchAll(/e\.code===['"]([a-z_]+)['"]/g)].map((m) => m[1]);
  assert.ok(codes.length >= 4, 'the sign-in screen maps several codes');
  for (const c of codes) assert.ok(emitted.has(c), `the page tests for "${c}", but the Worker never sends it`);
});

test('the page has no leftovers from the pre-core Worker', () => {
  for (const old of ['account_conflict', 'missing_id_token']) assert.ok(!page.includes(old), `page still mentions ${old}`);
  assert.ok(!/status\s*===?\s*413/.test(page), 'a too-large save is 400 body_too_large now, not 413');
});

test('the page handles the codes a user can now meet', () => {
  // sign-in screen: account_already_linked, not_invited, invalid_token and email_not_verified have their own message
  for (const c of ['account_already_linked', 'not_invited', 'invalid_token', 'email_not_verified']) assert.ok(page.includes(`'${c}'`), c);
  // saving: 409 opens the "changed on another device" screen, 401 signs out, anything else (400 body_too_large, 413 too_large, 403, 5xx) shows "Save failed"
  assert.match(page, /if\(e\.status===409\)\{loaded\.current=false;setConflict\(true\)/);
  assert.match(page, /if\(e\.status===401\)\{setToken\(null\);setUser\(null\);return;\}/);
  assert.match(page, /const retryable=!e\.status\|\|e\.status>=500;/); // only network errors and 5xx are retried; 4xx never
  assert.match(page, /RETRY_WAITS=\[5000,15000,60000\]/);               // capped: three retries, then stop
  // the page never reads any error field except the code
  assert.ok(!/currentVersion/.test(page));
});

test('the CDN scripts are pinned to exact versions and carry an integrity hash', () => {
  const tags = [...page.matchAll(/<script src="(https:\/\/unpkg\.com\/[^"]+)"([^>]*)>/g)];
  assert.equal(tags.length, 3, 'react, react-dom and babel');
  for (const [, url, rest] of tags) {
    assert.match(url, /@\d+\.\d+\.\d+\//, `${url} must name an exact version`);
    assert.match(rest, /integrity="sha384-[A-Za-z0-9+/]+=*"/, `${url} needs an integrity hash`);
    assert.match(rest, /crossorigin="anonymous"/);
  }
});

test('the home-screen icon: three head lines, a relative manifest, clean PNGs', () => {
  assert.match(page, /<meta name="theme-color" content="#[0-9a-fA-F]{6}">/);
  assert.ok(page.includes('<link rel="apple-touch-icon" href="icons/icon-180.png">'));
  assert.ok(page.includes('<link rel="manifest" href="icons/manifest.webmanifest">'));
  const m = JSON.parse(readFileSync(join(ROOT, 'web/icons/manifest.webmanifest'), 'utf8'));
  assert.equal(m.start_url, '../');   // relative, so it works under /PACKR/ and opens the app root
  assert.equal(m.scope, '../');
  assert.equal(m.display, 'browser'); // opens as a normal browser tab, so sign-in behaves as before
  assert.deepEqual(m.icons.map((i) => i.sizes), ['192x192', '512x512']);
  for (const i of m.icons) assert.ok(!/^(\/|[a-z]+:)/i.test(i.src), `${i.src} must be a relative path`);
  for (const size of [180, 192, 512]) {
    const png = readFileSync(join(ROOT, `web/icons/icon-${size}.png`));
    assert.equal(png.readUInt32BE(16), size);
    assert.equal(png.readUInt32BE(20), size);
    // only image chunks: no text, EXIF or provenance data
    const chunks = [];
    for (let p = 8; p < png.length; p += 12 + png.readUInt32BE(p)) chunks.push(png.toString('latin1', p + 4, p + 8));
    assert.ok(chunks.every((c) => ['IHDR', 'IDAT', 'IEND'].includes(c)), `icon-${size}.png has extra chunks: ${chunks}`);
  }
});

test('the icon is used everywhere: tab, share card, and in the app', () => {
  assert.ok(page.includes('<link rel="icon" type="image/png" sizes="192x192" href="icons/icon-192.png">'));
  const base = 'https://balthraka.github.io/PACKR/';
  assert.ok(page.includes('<link rel="icon" type="image/png" sizes="32x32" href="icons/icon-32.png">'));
  assert.ok(page.includes('<meta property="og:image:width" content="1200">') && page.includes('<meta property="og:image:height" content="630">'));
  for (const t of [`<meta property="og:image" content="${base}icons/og-image.png">`, `<meta property="og:url" content="${base}">`, '<meta property="og:title" content="Packr">', '<meta name="twitter:card" content="summary_large_image">']) assert.ok(page.includes(t), t);
  assert.ok(page.includes('og:description') && page.includes('name="description"'));
  for (const [f, w, h] of [['icon-32.png', 32, 32], ['og-image.png', 1200, 630]]) {  // the tab icon and the og:image exist, with the sizes the head lines claim
    const png = readFileSync(join(ROOT, 'web/icons', f));
    assert.equal(png.readUInt32BE(16), w);
    assert.equal(png.readUInt32BE(20), h);
    const chunks = [];
    for (let p = 8; p < png.length; p += 12 + png.readUInt32BE(p)) chunks.push(png.toString('latin1', p + 4, p + 8));
    assert.ok(chunks.every((c) => ['IHDR', 'IDAT', 'IEND'].includes(c)), `${f} has extra chunks: ${chunks}`);
  }
  // the same image is shown in the app header, home and sign-in screens
  assert.ok((page.match(/<Logo size=/g) || []).length >= 4);
  // in the header the icon is part of the PACKR button that goes back to the home screen
  assert.match(page, /<button onClick=\{onHome\} className="bb"[\s\S]{0,400}?>\s*<Logo size=\{\d+\}\/>PACKR\s*<\/button>/);
  assert.ok(page.includes('src="icons/icon-192.png"'));
});
