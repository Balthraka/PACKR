// scripts/invite.mjs: made-up address, local throwaway database (Miniflare), nothing remote.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync, spawnSync } from 'node:child_process';
import { mkdtempSync, readFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { app } from '../src/index.js';
import { ROOT, newDb, migrate, runSql, one, count, google, makeEnv, caller } from './helpers.mjs';

const run = (...args) => spawnSync('node', ['scripts/invite.mjs', ...args], { cwd: ROOT, encoding: 'utf8' });

test('invite script: adds a person once, is harmless twice, rejects bad input, and the row signs in', async () => {
  const { mf, db } = await newDb();
  try {
    await migrate(db);
    const dir = mkdtempSync(join(tmpdir(), 'packr-invite-'));
    const file = join(dir, 'invite.sql');

    // first run: written with --out, applied locally
    execFileSync('node', ['scripts/invite.mjs', '--email', ' Invitee@Example.com ', '--name', "Test O'Person", '--out', file], { cwd: ROOT });
    const sql = readFileSync(file, 'utf8');
    assert.equal(sql.match(/INSERT/g).length, 1, 'one statement');
    assert.match(sql, /ON CONFLICT\(email\) DO NOTHING/);
    await runSql(db, sql);
    const row = await one(db, "SELECT * FROM users WHERE email = 'invitee@example.com'");
    assert.ok(row, 'row exists with the email lowercased and trimmed');
    assert.equal(row.display_name, "Test O'Person");
    assert.match(row.id, /^[0-9a-f-]{36}$/);
    assert.equal(typeof row.created_at, 'number');
    assert.ok(row.created_at > 1.7e12, 'created_at is milliseconds, as in the rest of Packr');
    assert.equal(row.google_sub, null);
    assert.equal(row.microsoft_sub, null);

    // second run: a new random id, but nothing changes
    await runSql(db, run('--email', 'invitee@example.com', '--name', 'Someone Else').stdout);
    assert.equal(await count(db, "SELECT count(*) AS n FROM users WHERE email = 'invitee@example.com'"), 1);
    assert.deepEqual(await one(db, "SELECT * FROM users WHERE email = 'invitee@example.com'"), row, 'row unchanged');

    // no --name: stored as an empty name; a quote or SQL in a name stays text
    await runSql(db, run('--email', 'noname@example.com').stdout);
    assert.equal((await one(db, "SELECT display_name AS d FROM users WHERE email = 'noname@example.com'")).d, '');
    await runSql(db, run('--email', 'tricky@example.com', '--name', "x'); DROP TABLE users;--").stdout);
    assert.equal((await one(db, "SELECT display_name AS d FROM users WHERE email = 'tricky@example.com'")).d, "x'); DROP TABLE users;--");
    assert.equal(await count(db, 'SELECT count(*) AS n FROM users'), 3);

    // bad input: nothing printed, exit code 1
    for (const bad of [[], ['--email', 'not-an-email'], ['--email']]) {
      const r = run(...bad);
      assert.equal(r.status, 1, JSON.stringify(bad));
      assert.equal(r.stdout, '');
    }

    // the invited row is accepted by sign-in in private mode: same id, the provider link is stored, and data starts empty
    const call = caller(app, makeEnv(db));
    const res = await call('/auth/google', { method: 'POST', body: { idToken: google({ sub: 'g-invitee', email: 'invitee@example.com' }) } });
    assert.equal(res.status, 200);
    const body = await res.json();
    assert.equal(body.user.id, row.id);
    assert.equal(body.user.email, 'invitee@example.com');
    assert.equal(await count(db, "SELECT count(*) AS n FROM identities WHERE user_id = ? AND provider = 'google' AND subject = 'g-invitee'", row.id), 1);
    const data = await (await call('/data', { token: body.token })).json();
    assert.deepEqual(data.data, { trips: [], templates: [] });
    // and a person who was not invited is still refused
    const no = await call('/auth/google', { method: 'POST', body: { idToken: google({ sub: 'g-x', email: 'uninvited@example.com' }) } });
    assert.equal(no.status, 403);
  } finally { await mf.dispose(); }
});
