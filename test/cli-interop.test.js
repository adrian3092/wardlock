// Cross-checks against the official age command-line tool (Go, by the age
// authors) in both directions. Skipped if age isn't installed.
// Set AGE_BIN / AGE_KEYGEN_BIN to point at specific binaries.

import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawnSync } from 'node:child_process';
import { keyFileText, lockBytes, lockText, makeKeys, readKeyFile, unlock } from '../src/core.js';

const AGE = process.env.AGE_BIN ?? 'age';
const KEYGEN = process.env.AGE_KEYGEN_BIN ?? (process.env.AGE_BIN ? path.join(path.dirname(AGE), `age-keygen${path.extname(AGE)}`) : 'age-keygen');

const run = (bin, args, input) => spawnSync(bin, args, { input, maxBuffer: 1 << 28 });
const probe = run(AGE, ['--version']);
const version = probe.status === 0 ? probe.stdout.toString().trim() : null;
const skip = version ? false : 'age CLI not found (install age 1.3+ or set AGE_BIN)';

let dir;
before(() => {
  if (!skip) dir = fs.mkdtempSync(path.join(os.tmpdir(), 'age-interop-'));
});
after(() => dir && fs.rmSync(dir, { recursive: true, force: true }));

function ok(r) {
  assert.equal(r.status, 0, `age failed: ${r.stderr?.toString()}`);
  return r.stdout;
}

test(`age CLI found: ${version ?? 'no'}`, { skip }, () => {
  const [, major, minor] = version.match(/v?(\d+)\.(\d+)/) ?? [];
  assert.ok(Number(major) > 1 || (Number(major) === 1 && Number(minor) >= 3), 'post-quantum keys need age 1.3 or newer');
});

test('page key file + page-locked file -> age CLI decrypts it', { skip }, async () => {
  const keys = await makeKeys();
  const keyPath = path.join(dir, 'page-key.txt');
  fs.writeFileSync(keyPath, keyFileText(keys));
  for (const size of [0, 1, 65536, 65537, 300_000]) {
    const data = crypto.randomBytes(size);
    const locked = path.join(dir, `page-${size}.age`);
    fs.writeFileSync(locked, await lockBytes(new Uint8Array(data), [keys.recipient]));
    const out = ok(run(AGE, ['-d', '-i', keyPath, locked]));
    assert.ok(Buffer.from(out).equals(data), `size ${size}`);
  }
});

test('page-locked message (armored) -> age CLI decrypts it', { skip }, async () => {
  const keys = await makeKeys();
  const keyPath = path.join(dir, 'page-key2.txt');
  fs.writeFileSync(keyPath, keyFileText(keys));
  const out = ok(run(AGE, ['-d', '-i', keyPath], await lockText('héllo from the browser', [keys.recipient])));
  assert.equal(out.toString('utf8'), 'héllo from the browser');
});

test('age-keygen key -> the page reads it, and both directions work', { skip }, async () => {
  const keyPath = path.join(dir, 'cli-key.txt');
  ok(run(KEYGEN, ['-pq', '-o', keyPath]));
  const key = await readKeyFile(fs.readFileSync(keyPath));
  assert.match(key.recipients[0], /^age1pq1/);
  const padlock = ok(run(KEYGEN, ['-y', keyPath])).toString().trim();
  assert.equal(padlock, key.recipients[0], 'page and age-keygen agree on the padlock');

  // CLI locks, page unlocks (binary and armored)
  const data = crypto.randomBytes(200_000);
  const bin = ok(run(AGE, ['-r', padlock], data));
  assert.ok(Buffer.from(await unlock(new Uint8Array(bin), key.identities)).equals(data));
  const armored = ok(run(AGE, ['-a', '-r', padlock], data)).toString();
  assert.ok(Buffer.from(await unlock(armored, key.identities)).equals(data));

  // page locks, CLI unlocks
  const locked = path.join(dir, 'to-cli.age');
  fs.writeFileSync(locked, await lockBytes(new Uint8Array(data), [padlock]));
  assert.ok(Buffer.from(ok(run(AGE, ['-d', '-i', keyPath, locked]))).equals(data));
});
