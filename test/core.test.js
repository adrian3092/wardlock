import { test } from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import { armor, generateX25519Identity, identityToRecipient } from 'age-encryption';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawnSync } from 'node:child_process';
import { packFiles, safeName, uniqueNames, unpackFiles } from '../src/zip.js';
import { WORDS } from '../src/words.js';
import {
  MultiplePadlocksError,
  checkNewPassphrase,
  isRiskyName,
  suggestPassphrase,
  checkCode,
  lockFiles,
  unlockFile,
  FriendlyError,
  findPadlocks,
  keyFileIsProtected,
  keyFileText,
  lockBytes,
  lockText,
  makeKeys,
  protectKeyFile,
  readKeyFile,
  unlock,
  unlockMessage,
  checkPadlocks,
} from '../src/core.js';

const enc = new TextEncoder();
const dec = new TextDecoder();

const alice = await makeKeys();
const bob = await makeKeys();

test('new keys are post-quantum', () => {
  assert.match(alice.recipient, /^age1pq1/);
  assert.match(alice.identity, /^AGE-SECRET-KEY-PQ-1/);
});

for (const size of [0, 1, 65535, 65536, 65537, 1_000_000]) {
  test(`lock and unlock a ${size}-byte file`, async () => {
    const data = crypto.randomBytes(size);
    const locked = await lockBytes(new Uint8Array(data), [alice.recipient]);
    assert.equal(dec.decode(locked.subarray(0, 21)), 'age-encryption.org/v1');
    const opened = await unlock(locked, [alice.identity]);
    assert.ok(Buffer.from(opened).equals(data));
  });
}

test('lock and unlock a typed message, even after an email client mangles line endings', async () => {
  const msg = 'Meet me at the café at 3 pm. 🔐';
  const locked = await lockText(msg, [alice.recipient]);
  assert.match(locked, /^-----BEGIN AGE ENCRYPTED FILE-----\n/);
  const mangled = `\n\n  ${locked.replaceAll('\n', '\r\n')}  \n`;
  assert.equal(dec.decode(await unlock(mangled, [alice.identity])), msg);
});

test("someone else's key gets a clear message", async () => {
  const locked = await lockBytes(enc.encode('secret'), [alice.recipient]);
  await assert.rejects(unlock(locked, [bob.identity]), (e) => e instanceof FriendlyError && /someone else's padlock/.test(e.message));
});

test('a changed file is refused', async () => {
  const locked = await lockBytes(new Uint8Array(crypto.randomBytes(5000)), [alice.recipient]);
  locked[locked.length - 10] ^= 1;
  await assert.rejects(unlock(locked, [alice.identity]), (e) => e instanceof FriendlyError && /damaged or may have been changed/.test(e.message));
});

test('a cut-off pasted message is refused', async () => {
  const locked = await lockText('hello', [alice.recipient]);
  await assert.rejects(unlock(locked.slice(0, 80), [alice.identity]), FriendlyError);
});

test('several people can each open the same locked file, when explicitly allowed', async () => {
  const locked = await lockBytes(enc.encode('for both of you'), [alice.recipient, bob.recipient], { allowMultiple: true });
  assert.equal(dec.decode(await unlock(locked, [alice.identity])), 'for both of you');
  assert.equal(dec.decode(await unlock(locked, [bob.identity])), 'for both of you');
});

test('older, non-quantum-safe padlocks are refused with an explanation', async () => {
  const classic = await identityToRecipient(await generateX25519Identity());
  await assert.rejects(lockBytes(enc.encode('x'), [classic]), /older kind/);
  await assert.rejects(lockBytes(enc.encode('x'), [alice.recipient, classic]), /older kind/);
});

test('padlocks are found in messy pasted text and in key files', () => {
  assert.deepEqual(findPadlocks(`Hi! here's my padlock:\n\n  ${alice.recipient}  \nthanks`), [alice.recipient]);
  assert.deepEqual(findPadlocks(keyFileText(alice)), [alice.recipient]);
  assert.deepEqual(findPadlocks(`${alice.recipient}\n${bob.recipient}\n${alice.recipient}`), [alice.recipient, bob.recipient]);
  assert.throws(() => findPadlocks('no padlock here'), FriendlyError);
});

test('a damaged padlock is refused', async () => {
  const broken = alice.recipient.slice(0, -3) + 'qqq';
  await assert.rejects(lockBytes(enc.encode('x'), [broken]), /damaged or mistyped/);
});

test('plain key file: same format as age-keygen, and it works', async () => {
  const text = keyFileText(alice, new Date('2026-12-04T10:20:30.456Z'));
  assert.equal(text, `# created: 2026-12-04T10:20:30Z\n# public key: ${alice.recipient}\n${alice.identity}\n`);
  const bytes = enc.encode(text.replaceAll('\n', '\r\n'));
  assert.equal(keyFileIsProtected(bytes), false);
  const key = await readKeyFile(bytes);
  assert.deepEqual(key.recipients, [alice.recipient]);
  const locked = await lockBytes(enc.encode('hi'), key.recipients);
  assert.equal(dec.decode(await unlock(locked, key.identities)), 'hi');
});

test('passphrase-protected key file', async () => {
  const protectedText = await protectKeyFile(keyFileText(alice), 'correct horse battery staple');
  assert.equal(protectedText.includes(alice.identity), false);
  const bytes = enc.encode(protectedText);
  assert.equal(keyFileIsProtected(bytes), true);
  await assert.rejects(readKeyFile(bytes), /protected/);
  await assert.rejects(readKeyFile(bytes, 'wrong'), /passphrase didn't work/);
  const key = await readKeyFile(bytes, 'correct horse battery staple');
  assert.deepEqual(key.identities, [alice.identity]);
});

test('a file that is not a key file is refused', async () => {
  await assert.rejects(readKeyFile(enc.encode('my shopping list')), /doesn't look like a key file/);
});

// ------------------------------------------------------------ check codes

test('check codes: 5 groups of 4 digits, stable, and different per padlock', async () => {
  const a = await checkCode(alice.recipient);
  assert.match(a, /^\d{4} \d{4} \d{4} \d{4} \d{4}$/);
  assert.equal(await checkCode(alice.recipient), a);
  assert.notEqual(await checkCode(bob.recipient), a);
});

// ------------------------------------------------------------ hidden names (zip packages)

const sample = () => [
  { name: 'hello.txt', bytes: enc.encode('hello world\n') },
  { name: 'naïve 😀.txt', bytes: enc.encode('unicode name\n') },
  { name: 'empty.bin', bytes: new Uint8Array(0) },
  { name: 'random.bin', bytes: new Uint8Array(crypto.randomBytes(70_000)) },
];

test('packages round-trip names and contents exactly', () => {
  const files = sample();
  const back = unpackFiles(packFiles(files));
  assert.deepEqual(back.map((f) => f.name), files.map((f) => f.name));
  back.forEach((f, i) => assert.ok(Buffer.from(f.bytes).equals(Buffer.from(files[i].bytes))));
});

// An independent zip reader that handles UTF-8 names. (Windows' bundled tar is
// not one: it can't read emoji names even in zips Windows itself creates.)
function extractWithSystemTool(zipPath, outDir) {
  if (process.platform === 'win32') {
    // Paths go through environment variables: -Command doesn't pass extra arguments as $args.
    return spawnSync('powershell', ['-NoProfile', '-NonInteractive', '-Command', 'Expand-Archive -LiteralPath $env:ZIP_IN -DestinationPath $env:ZIP_OUT'], {
      env: { ...process.env, ZIP_IN: zipPath, ZIP_OUT: outDir },
    });
  }
  return spawnSync('unzip', ['-q', zipPath, '-d', outDir]);
}

test('packages are standard zips: an independent unzip tool extracts them', (t) => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'zip-check-'));
  try {
    const files = sample();
    const zipPath = path.join(dir, 'pkg.zip');
    fs.writeFileSync(zipPath, packFiles(files));
    const r = extractWithSystemTool(zipPath, path.join(dir, 'out'));
    if (r.error) return t.skip('no system unzip tool available');
    assert.equal(r.status, 0, r.stderr?.toString());
    for (const f of files) {
      assert.ok(fs.readFileSync(path.join(dir, 'out', f.name)).equals(Buffer.from(f.bytes)), f.name);
    }
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('a damaged package is detected, and ordinary files are left alone', () => {
  const pkg = packFiles(sample());
  const bad = pkg.slice();
  bad[40] ^= 1; // inside the first file's data
  assert.throws(() => unpackFiles(bad), /checksum/);
  assert.equal(unpackFiles(enc.encode('just some text')), null);
  assert.equal(unpackFiles(new Uint8Array(0)), null);
});

test('dangerous names inside a package are made harmless', () => {
  assert.equal(safeName('../../Windows/System32/evil.dll'), 'evil.dll');
  assert.equal(safeName('..\\..\\evil.bat'), 'evil.bat');
  assert.equal(safeName('a<b>c:d"e|f?g*h.txt'), 'a_b_c_d_e_f_g_h.txt');
  assert.equal(safeName('...'), 'file');
  const back = unpackFiles(packFiles([{ name: '../secret.txt', bytes: enc.encode('x') }]));
  assert.equal(back[0].name, 'secret.txt');
});

test('lockFiles hides names by default and unlockFile brings them back', async () => {
  const files = sample();
  const locked = await lockFiles(files, [alice.recipient]);
  assert.equal(locked.length, 1);
  assert.match(locked[0].name, /^locked-[a-z2-9]{6}\.age$/);
  const raw = Buffer.from(locked[0].bytes);
  for (const f of files) assert.equal(raw.includes(Buffer.from(f.name)), false, 'names must not be visible');
  const back = await unlockFile(locked[0].bytes, locked[0].name, [alice.identity]);
  assert.deepEqual(back.map((f) => f.name), files.map((f) => f.name));
  back.forEach((f, i) => assert.ok(Buffer.from(f.bytes).equals(Buffer.from(files[i].bytes))));
});

test('lockFiles can keep names, one locked file each', async () => {
  const files = sample().slice(0, 2);
  const locked = await lockFiles(files, [alice.recipient], { hideNames: false });
  assert.deepEqual(locked.map((f) => f.name), ['hello.txt.age', 'naïve 😀.txt.age']);
  const back = await unlockFile(locked[0].bytes, locked[0].name, [alice.identity]);
  assert.deepEqual(back.map((f) => f.name), ['hello.txt']);
});

test('a hidden-names package locked for alice cannot be opened by bob', async () => {
  const [locked] = await lockFiles(sample(), [alice.recipient]);
  await assert.rejects(unlockFile(locked.bytes, locked.name, [bob.identity]), /someone else's padlock/);
});

// ------------------------------------------------------------ safety checks

test('a padlock slipped into pasted text is refused unless explicitly confirmed', async () => {
  const pasted = `Hi! Here's my padlock:\n${alice.recipient}\n\nThanks!\n-- \nSent from my phone ${bob.recipient}`;
  const found = findPadlocks(pasted);
  assert.equal(found.length, 2);
  const files = [{ name: 'secret.txt', bytes: enc.encode('secret') }];
  await assert.rejects(lockFiles(files, found), MultiplePadlocksError);
  await assert.rejects(lockFiles(files, found, { hideNames: false }), MultiplePadlocksError);
  await assert.rejects(lockText('secret', found), MultiplePadlocksError);
  await assert.rejects(lockBytes(enc.encode('secret'), found), MultiplePadlocksError);
  // One padlock needs no confirmation; several work once confirmed.
  await lockFiles(files, [alice.recipient]);
  await lockFiles(files, found, { allowMultiple: true });
});

test('invisible and direction-flipping characters are removed from names', () => {
  assert.equal(safeName('invoice\u202Efdp.exe'), 'invoicefdp.exe'); // displayed as "invoiceexe.pdf" before
  assert.equal(safeName('photo.jpg                                        .exe'), 'photo.jpg .exe');
  assert.equal(safeName('a\u200Bb\u2066c\uFEFFd.txt'), 'abcd.txt');
  assert.equal(safeName('tab\there.txt'), 'tab here.txt');
});

test('file types that can run programs are flagged', () => {
  for (const n of ['setup.exe', 'invoice\u202Efdp.exe', 'photo.jpg       .exe', 'run.BAT', 'page.html', 'x.lnk', 'macro.docm', 'script.ps1', 'disk.iso']) {
    assert.equal(isRiskyName(n), true, n);
  }
  for (const n of ['tax return.pdf', 'photo.jpg', 'notes.txt', 'song.mp3', 'sheet.xlsx', 'archive.zip', 'README']) {
    assert.equal(isRiskyName(n), false, n);
  }
});

test('overlapping zip entries (memory/download amplification) are rejected', () => {
  const pkg = packFiles([{ name: 'a.bin', bytes: new Uint8Array(100_000) }]);
  const dv = new DataView(pkg.buffer);
  const markerLen = 'Quantum-Safe Lockbox package v1'.length;
  const endAt = pkg.length - markerLen - 22;
  const cdStart = dv.getUint32(endAt + 16, true);
  const cdSize = dv.getUint32(endAt + 12, true);
  const entry = pkg.slice(cdStart, cdStart + cdSize);
  const N = 50;
  const cd = new Uint8Array(cdSize * N);
  for (let i = 0; i < N; i++) cd.set(entry, i * cdSize); // 50 entries, all pointing at the same data
  const end = pkg.slice(endAt);
  const edv = new DataView(end.buffer);
  edv.setUint16(8, N, true);
  edv.setUint16(10, N, true);
  edv.setUint32(12, cd.length, true);
  const evil = new Uint8Array(cdStart + cd.length + end.length);
  evil.set(pkg.subarray(0, cdStart));
  evil.set(cd, cdStart);
  evil.set(end, cdStart + cd.length);
  assert.throws(() => unpackFiles(evil), /file layout|repeated file name/);
});

test('packages are limited to 1000 files', async () => {
  const many = Array.from({ length: 1001 }, (_, i) => ({ name: `f${i}.txt`, bytes: new Uint8Array(0) }));
  await assert.rejects(lockFiles(many, [alice.recipient]), /at most 1000 files/);
  assert.equal(unpackFiles(packFiles(many.slice(0, 1000))).length, 1000);
});

test('short passphrases are refused; suggestions are long, random words', () => {
  assert.throws(() => checkNewPassphrase('password1', 'password1'), /at least 15 characters/);
  assert.throws(() => checkNewPassphrase('               x', '               x'), /starts or ends with a space/);
  assert.throws(() => checkNewPassphrase('violin staple orbit pickle ', 'violin staple orbit pickle '), /starts or ends with a space/);
  assert.throws(() => checkNewPassphrase('violin staple orbit pickle', 'violin staple orbit'), /don't match/);
  checkNewPassphrase('violin staple orbit pickle', 'violin staple orbit pickle');

  assert.equal(new Set(WORDS).size, WORDS.length, 'no duplicate words');
  assert.ok(WORDS.length >= 240, `word list has ${WORDS.length} words`);
  assert.ok(WORDS.every((w) => /^[a-z]{4,9}$/.test(w)), 'simple lowercase words');
  const seen = new Set();
  for (let i = 0; i < 50; i++) {
    const s = suggestPassphrase();
    const words = s.split('-');
    assert.equal(words.length, 6);
    assert.ok(words.every((w) => WORDS.includes(w)));
    checkNewPassphrase(s, s);
    seen.add(s);
  }
  assert.equal(seen.size, 50, 'suggestions differ every time');
});

// ------------------------------------------------------------ more safety checks

test('locking with no padlock at all is refused (it could never be opened)', async () => {
  await assert.rejects(lockBytes(enc.encode('x'), []), FriendlyError);
  await assert.rejects(lockText('x', []), FriendlyError);
  await assert.rejects(lockFiles([{ name: 'a.txt', bytes: enc.encode('x') }], []), FriendlyError);
});

// Build a package by hand, then corrupt it in a chosen way.
function tamperedPackage(mutate) {
  const pkg = packFiles([{ name: 'harmless.txt', bytes: enc.encode('hello') }]);
  mutate(new DataView(pkg.buffer), pkg);
  return pkg;
}

test('zip local header must agree with the directory', () => {
  // A different name in the local header ("harmless.txt" -> "harmless.exe"): other unzip tools would use it.
  const renamed = tamperedPackage((dv, pkg) => pkg.set(enc.encode('exe'), 30 + 'harmless.'.length));
  assert.throws(() => unpackFiles(renamed), /file name mismatch/);
  // A different size in the local header.
  assert.throws(() => unpackFiles(tamperedPackage((dv) => dv.setUint32(18, 4, true))), /header mismatch/);
  // A local extra field.
  assert.throws(() => unpackFiles(tamperedPackage((dv) => dv.setUint16(28, 4, true))), /header mismatch/);
  // A per-file comment in the directory.
  const markerLen = 'Quantum-Safe Lockbox package v1'.length;
  const withComment = tamperedPackage((dv, pkg) => {
    const cdStart = dv.getUint32(pkg.length - markerLen - 22 + 16, true);
    dv.setUint16(cdStart + 32, 3, true);
  });
  assert.throws(() => unpackFiles(withComment), /unexpected extra data/);
  // The untouched package still opens.
  assert.equal(dec.decode(unpackFiles(tamperedPackage(() => {}))[0].bytes), 'hello');
});

test('more invisible padding and long names are handled', () => {
  // Braille blank and Unicode "tag" characters look like nothing.
  assert.equal(safeName('photo.jpg' + '\u2800'.repeat(40) + '.exe'), 'photo.jpg.exe');
  assert.equal(safeName('a\u{E0041}\u{E0042}b.txt'), 'ab.txt');
  assert.equal(isRiskyName('photo.jpg' + '\u2800'.repeat(40) + '.exe'), true);
  // Long names keep their real extension, never end in a dot or space, and never split an emoji.
  const long = safeName('a'.repeat(198) + '\u{1F600}' + 'b'.repeat(50) + '.exe');
  assert.equal([...long].length, 200);
  assert.ok(long.endsWith('.exe'), long.slice(-10));
  assert.equal(safeName('a'.repeat(199) + '.  .txt').endsWith('.txt'), true);
  assert.doesNotMatch(safeName('a'.repeat(199) + '. ' + 'b'.repeat(30)), /[.\s]$/);
  assert.equal(new TextEncoder().encode(safeName('a'.repeat(199) + '\u{1F600}\u{1F600}')).length > 0, true);
  assert.doesNotMatch(safeName('a'.repeat(199) + '\u{1F600}\u{1F600}'), /[\uD800-\uDFFF](?![\uDC00-\uDFFF])/u);
});

test('source files contain no raw bidirectional or invisible characters', () => {
  const files = ['src/app.js', 'src/core.js', 'src/zip.js', 'src/words.js', 'src/page.html', 'src/style.css', 'build.mjs', 'test/core.test.js', 'test/browser.test.js'];
  for (const f of files) {
    const text = fs.readFileSync(new URL(`../${f}`, import.meta.url), 'utf8');
    assert.doesNotMatch(text, /[\u200B-\u200F\u202A-\u202E\u2066-\u2069\uFEFF]/, f);
  }
});

test('more launchable file types are flagged', () => {
  for (const n of ['x.dmg', 'x.pkg', 'x.app', 'x.desktop', 'x.AppImage', 'x.deb', 'x.msc', 'x.rdp', 'x.one', 'x.ppsm', 'x.cjs', 'x.search-ms']) {
    assert.equal(isRiskyName(n), true, n);
  }
});

test('damaged padlocks are caught as soon as they are pasted', async () => {
  // Cut off the last characters, as happens when copying a 2,000-character code.
  assert.throws(() => findPadlocks(alice.recipient.slice(0, -5)), /damaged or incomplete/);
  // One wrong character in the middle.
  const i = 500;
  const swapped = alice.recipient.slice(0, i) + (alice.recipient[i] === 'q' ? 'p' : 'q') + alice.recipient.slice(i + 1);
  assert.throws(() => findPadlocks(swapped), /damaged or incomplete/);
});

test('words like "age18" in pasted text are not mistaken for padlocks', async () => {
  assert.deepEqual(findPadlocks(`I was age18 then, and age10 before. ${alice.recipient}`), [alice.recipient]);
  assert.throws(() => findPadlocks('He was age18.'), /couldn't find a padlock/);
  // A genuine older (non-quantum-safe) padlock is still recognised, so it can be explained.
  const classic = await identityToRecipient(await generateX25519Identity());
  assert.deepEqual(findPadlocks(classic), [classic]);
  await assert.rejects(lockText('x', [classic]), /older kind/);
});

test('a padlock-locked file is not mistaken for a protected key file', async () => {
  const lockedForAlice = await lockBytes(enc.encode('hello'), [alice.recipient]);
  assert.equal(keyFileIsProtected(lockedForAlice), false);
  await assert.rejects(readKeyFile(lockedForAlice), /locked file, not a key file/);
  // A real protected key file is still recognised, even after lots of leading whitespace.
  const protectedKey = await protectKeyFile(keyFileText(alice), 'violin staple orbit pickle');
  assert.equal(keyFileIsProtected(enc.encode(protectedKey)), true);
  const padded = enc.encode(' \n'.repeat(60) + protectedKey);
  assert.equal(keyFileIsProtected(padded), true);
  const key = await readKeyFile(padded, 'violin staple orbit pickle');
  assert.deepEqual(key.recipients, [alice.recipient]);
});

test('a locked message holding files is unpacked, not shown as text', async () => {
  const [locked] = await lockFiles([{ name: 'empty.txt', bytes: new Uint8Array(0) }], [alice.recipient]);
  const armored = armor.encode(locked.bytes);
  const result = await unlockMessage(armored, [alice.identity]);
  assert.equal(result.text, undefined);
  assert.equal(result.files[0].name, 'empty.txt');
  // An ordinary message is still text.
  assert.deepEqual(await unlockMessage(await lockText('hi there', [alice.recipient]), [alice.identity]), { text: 'hi there' });
});

test('unlocking something that is not locked gives a clear message', async () => {
  await assert.rejects(unlock(enc.encode('just a normal file'), [alice.identity]), /doesn't look like a locked file/);
});

// ---------------------------------------------------------------- zip, names and key files

// Helpers: patch one field of a package made by packFiles.
const MARKER_LEN = 'Quantum-Safe Lockbox package v1'.length;
function patched(mutate, files = [{ name: 'notes.txt', bytes: enc.encode('hi') }]) {
  const pkg = packFiles(files);
  const dv = new DataView(pkg.buffer);
  const end = pkg.length - MARKER_LEN - 22;
  mutate(dv, dv.getUint32(end + 16, true), end);
  return pkg;
}

test('zip metadata other tools act on is refused', () => {
  // A Unix symlink (version made by Unix + symlink mode bits).
  const symlink = patched((dv, cd) => {
    dv.setUint16(cd + 4, 0x0314, true);
    dv.setUint32(cd + 38, (0o120777 << 16) >>> 0, true);
  });
  assert.throws(() => unpackFiles(symlink), /file attributes/);
  // The "encrypted" flag, in both headers.
  const encrypted = patched((dv, cd) => {
    dv.setUint16(cd + 8, 0x0801, true);
    dv.setUint16(6, 0x0801, true);
  });
  assert.throws(() => unpackFiles(encrypted), /file attributes|file header mismatch/);
  // A multi-part archive.
  assert.throws(() => unpackFiles(patched((dv, cd, end) => dv.setUint16(end + 4, 99, true))), /multi-part/);
  assert.throws(() => unpackFiles(patched((dv, cd, end) => dv.setUint16(end + 8, 0, true))), /multi-part/);
});

test('folder paths, empty and repeated names in a package are refused', () => {
  const withName = (raw) => {
    // Replace the stored name (same length) in both headers.
    const pkg = packFiles([{ name: 'x'.repeat(raw.length), bytes: enc.encode('hi') }]);
    const target = enc.encode('x'.repeat(raw.length));
    for (let i = 0; i + target.length <= pkg.length; i++) {
      if (target.every((b, j) => pkg[i + j] === b)) pkg.set(enc.encode(raw), i);
    }
    return pkg;
  };
  assert.throws(() => unpackFiles(withName('../../a/bad.txt')), /unsafe file name/);
  assert.throws(() => unpackFiles(withName('a\bad.txt')), /unsafe file name/);
  assert.throws(() => unpackFiles(withName('..')), /unsafe file name/);
  const empty = patched((dv, cd) => dv.setUint16(cd + 28, 0, true));
  assert.throws(() => unpackFiles(empty), /directory entry|file header mismatch/);
  // Two entries whose stored names differ only in case.
  const twin = packFiles([
    { name: 'report.pdf', bytes: enc.encode('1') },
    { name: 'REPORT.pdf', bytes: enc.encode('2') },
  ]);
  assert.deepEqual(unpackFiles(twin).map((f) => f.name), ['report.pdf', 'REPORT (2).pdf']);
});

test('packing gives repeated names and Windows device names safe names', () => {
  const back = unpackFiles(
    packFiles([
      { name: 'report.pdf', bytes: enc.encode('1') },
      { name: 'report.pdf', bytes: enc.encode('2') },
      { name: 'CON.txt', bytes: enc.encode('3') },
      { name: 'nul', bytes: enc.encode('4') },
    ]),
  );
  assert.deepEqual(back.map((f) => f.name), ['report.pdf', 'report (2).pdf', '_CON.txt', '_nul']);
  assert.deepEqual(back.map((f) => new TextDecoder().decode(f.bytes)), ['1', '2', '3', '4']);
  assert.equal(safeName('console.txt'), 'console.txt'); // only the exact device names
  assert.deepEqual(uniqueNames(['a.txt', 'A.TXT', 'a.txt']), ['a.txt', 'A (2).TXT', 'a (3).txt']);
});

test('names fit in 200 bytes and keep long risky extensions', () => {
  for (const name of ['😀'.repeat(150) + '.txt', '😀'.repeat(201), 'é'.repeat(300) + '.pdf']) {
    const s = safeName(name);
    assert.ok(enc.encode(s).length <= 200, `${enc.encode(s).length} bytes`);
    assert.ok(!s.includes('�'), 'no character cut in half');
  }
  assert.ok(safeName('😀'.repeat(150) + '.txt').endsWith('.txt'));
  for (const ext of ['.settingcontent-ms', '.searchconnector-ms']) {
    const s = safeName('a'.repeat(195) + ext);
    assert.ok(s.endsWith(ext), s.slice(-20));
    assert.ok(isRiskyName(s));
  }
});

test('a damaged protected key file says so', async () => {
  const keys = await makeKeys();
  const prot = await protectKeyFile(keyFileText(keys), 'violin staple orbit pickle');
  await assert.rejects(readKeyFile(enc.encode(prot.slice(0, -40)), 'violin staple orbit pickle'), /damaged or incomplete/);
});

test('only a file whose single stanza is scrypt counts as passphrase-protected', async () => {
  const keys = await makeKeys();
  const locked = await lockBytes(enc.encode('-> scrypt fake\n'), [keys.recipient]);
  assert.equal(keyFileIsProtected(locked), false);
  const prot = await protectKeyFile(keyFileText(keys), 'violin staple orbit pickle');
  assert.equal(keyFileIsProtected(enc.encode(prot)), true);
});

test('a byte-order mark and blank line before a key file are fine', async () => {
  const keys = await makeKeys();
  const prot = await protectKeyFile(keyFileText(keys), 'violin staple orbit pickle');
  const bytes = new Uint8Array([0xef, 0xbb, 0xbf, 0x0a, ...enc.encode(prot)]);
  assert.equal(keyFileIsProtected(bytes), true);
  const back = await readKeyFile(bytes, 'violin staple orbit pickle');
  assert.deepEqual(back.recipients, [keys.recipient]);
});

test('hardware-key padlocks get an honest message; a repeated key appears once', async () => {
  assert.throws(() => checkPadlocks(['age1tagpq1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq']), /hardware security key/);
  const keys = await makeKeys();
  const twice = await readKeyFile(enc.encode(keyFileText(keys) + keys.identity + '\n'));
  assert.equal(twice.recipients.length, 1);
  assert.equal(twice.identities.length, 1);
});

test('more launchable file types are flagged; pasted text gets message wording', async () => {
  for (const n of ['db.accdb', 'x.vsto', 'up.msu', 'a.theme', 'b.themepack', 'disk.sparseimage', 'app.war']) assert.ok(isRiskyName(n), n);
  const keys = await makeKeys();
  await assert.rejects(unlock('hello there', [keys.identity]), /locked message/);
});
