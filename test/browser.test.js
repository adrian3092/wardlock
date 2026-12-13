// Drives the built page (dist/wardlock.html) in a real browser, the way a
// person would. Uses Microsoft Edge (ships with Windows) or Chrome via
// playwright-core; set BROWSER_CHANNEL=chrome to use Chrome instead.

import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { pathToFileURL, fileURLToPath } from 'node:url';
import { chromium } from 'playwright-core';
import { armor } from 'age-encryption';
import { checkCode, keyFileText, lockFiles, makeKeys, readKeyFile, unlockFile } from '../src/core.js';
import { unpackFiles } from '../src/zip.js';

const root = path.join(path.dirname(fileURLToPath(import.meta.url)), '..');
const pageUrl = pathToFileURL(path.join(root, 'dist', 'wardlock.html')).href;

let browser, page, dir;
const requests = [];
const problems = [];

async function saveDownload(trigger) {
  const [dl] = await Promise.all([page.waitForEvent('download'), trigger()]);
  const p = path.join(dir, dl.suggestedFilename());
  await dl.saveAs(p);
  return p;
}

const status = (id) => page.locator(`#${id}`).textContent();

before(async () => {
  assert.ok(fs.existsSync(path.join(root, 'dist', 'wardlock.html')), 'run `npm run build` first');
  dir = fs.mkdtempSync(path.join(os.tmpdir(), 'wardlock-'));
  browser = await chromium.launch({ channel: process.env.BROWSER_CHANNEL ?? 'msedge' });
  const context = await browser.newContext({ acceptDownloads: true });
  // Record (and stop) every request that actually tries to leave the browser.
  // Requests the page's security policy blocks never get this far.
  await context.route(/^(https?|wss?|ftp):/i, (route) => {
    requests.push(route.request().url());
    route.abort();
  });
  page = await context.newPage();
  page.on('pageerror', (e) => problems.push(`page error: ${e.message}`));
  page.on('console', (m) => m.type() === 'error' && problems.push(`console: ${m.text()}`));
  await page.goto(pageUrl);
});

after(async () => {
  await browser?.close();
  if (dir) fs.rmSync(dir, { recursive: true, force: true });
});

let padlock, keyFile, lockedMessage, lockedFile, original, myCheckCode;

async function saveDownloads(count, trigger) {
  const downloads = [];
  const done = new Promise((resolve) => {
    const on = (dl) => {
      downloads.push(dl);
      if (downloads.length === count) {
        page.off('download', on);
        resolve();
      }
    };
    page.on('download', on);
  });
  await trigger();
  await done;
  const paths = [];
  for (const dl of downloads) {
    const p = path.join(dir, `${paths.length}-${dl.suggestedFilename()}`);
    await dl.saveAs(p);
    paths.push({ path: p, name: dl.suggestedFilename() });
  }
  return paths;
}
const PASS = 'violin staple orbit pickle';

test('page loads with no errors and its scripts run under the strict security policy', async () => {
  assert.equal(await page.title(), 'Wardlock');
  assert.equal(await page.locator('#make-keys').isVisible(), true);
  assert.deepEqual(problems, []);
});

// Note: a security policy cannot stop a page from navigating away, so this
// checks the ways it *can* block (and the page itself never navigates).
test('the security policy blocks network requests and beacons', async () => {
  const violations = await page.evaluate(async () => {
    // Collect the browser's own reports of what the security policy blocked.
    const seen = [];
    document.addEventListener('securitypolicyviolation', (e) => seen.push(`${e.effectiveDirective} ${e.blockedURI}`));
    await fetch('https://example.com/beacon').catch(() => {});
    await new Promise((r) => {
      const i = new Image();
      i.onload = i.onerror = r;
      i.src = 'https://example.com/pixel.png';
    });
    await new Promise((r) => setTimeout(r, 100));
    return seen;
  });
  assert.deepEqual(violations.sort(), ['connect-src https://example.com/beacon', 'img-src https://example.com/pixel.png']);
  problems.length = 0; // the policy violations this deliberately caused are expected
});

test('make a padlock and key, and save the key protected by a passphrase', async () => {
  await page.click('#make-keys');
  await page.locator('#keys-result').waitFor();
  padlock = (await page.locator('#my-padlock').textContent()).trim();
  assert.match(padlock, /^age1pq1[0-9a-z]+$/);
  myCheckCode = await page.locator('#my-check-code').textContent();
  assert.equal(myCheckCode, await checkCode(padlock));

  await page.fill('#new-pass', PASS);
  await page.fill('#new-pass2', 'a typo');
  await page.click('#save-key');
  await page.getByText("The two passphrases don't match.").waitFor();

  await page.fill('#new-pass2', PASS);
  keyFile = await saveDownload(() => page.click('#save-key'));
  assert.equal(path.basename(keyFile), 'my-secret-key.age');
  const content = fs.readFileSync(keyFile, 'utf8');
  assert.match(content, /^-----BEGIN AGE ENCRYPTED FILE-----/);
  assert.equal(content.includes('AGE-SECRET-KEY'), false, 'the secret must not be readable without the passphrase');

  // The saved key file really is the key for the padlock shown on screen.
  const key = await readKeyFile(fs.readFileSync(keyFile), PASS);
  assert.deepEqual(key.recipients, [padlock]);
  // The passphrase doesn't stay on the page after saving.
  assert.equal(await page.inputValue('#new-pass'), '');
  assert.equal(await page.inputValue('#new-pass2'), '');
});

test('passphrase rules, suggestions, and the no-passphrase warning', async () => {
  // No password-manager hints on any passphrase field.
  for (const id of ['new-pass', 'new-pass2', 'existing-pass', 'key-pass']) {
    assert.equal(await page.getAttribute(`#${id}`, 'autocomplete'), 'off', id);
  }
  await page.fill('#new-pass', 'password1');
  await page.fill('#new-pass2', 'password1');
  await page.click('#save-key');
  await page.getByText('Please use a longer passphrase').waitFor();

  await page.click('#suggest-pass');
  const suggested = await page.inputValue('#new-pass');
  assert.match(suggested, /^[a-z]+(-[a-z]+){5}$/);
  assert.equal(await page.inputValue('#new-pass2'), suggested);
  assert.match(await page.locator('#suggested').textContent(), new RegExp(suggested));

  assert.equal(await page.locator('#no-pass-warning').isVisible(), false);
  await page.uncheck('#use-passphrase');
  assert.equal(await page.locator('#no-pass-warning').isVisible(), true);
  page.once('dialog', (d) => {
    assert.match(d.message(), /without a passphrase/i);
    d.dismiss();
  });
  let downloaded = false;
  const onDl = () => (downloaded = true);
  page.on('download', onDl);
  await page.click('#save-key');
  await page.waitForTimeout(300);
  page.off('download', onDl);
  assert.equal(downloaded, false, 'cancelling must not save an unprotected key');
  await page.check('#use-passphrase');
  assert.equal(await page.locator('#no-pass-warning').isVisible(), false);
});

test('save padlock as a file and drop it onto the Lock tab', async () => {
  const padlockFile = await saveDownload(() => page.click('#save-padlock'));
  assert.equal(path.basename(padlockFile), 'my-padlock.txt');
  const padlockText = fs.readFileSync(padlockFile, 'utf8');
  assert.match(padlockText, new RegExp(padlock));
  assert.match(padlockText, new RegExp(myCheckCode));

  await page.click('#tab-lock');
  await page.evaluate((content) => {
    const dt = new DataTransfer();
    dt.items.add(new File([content], 'my-padlock.txt', { type: 'text/plain' }));
    document.getElementById('padlocks').dispatchEvent(new DragEvent('drop', { dataTransfer: dt, bubbles: true, cancelable: true }));
  }, padlockText);
  await page.locator('#padlock-check').waitFor();
  assert.match(await status('padlock-status'), /✓ Padlock found/);
  assert.equal(await page.locator('#padlock-check-list .code').textContent(), myCheckCode);
});

test('lock a message for that padlock', async () => {
  await page.click('#tab-lock');
  await page.fill('#padlocks', `Hi, here's my padlock:\n${padlock}\n`);
  assert.match(await status('padlock-status'), /✓ Padlock found/);
  // The sender sees the same check code the owner sees, ready to compare by phone.
  await page.locator('#padlock-check').waitFor();
  assert.equal(await page.locator('#padlock-check-list .code').textContent(), myCheckCode);
  await page.check('input[name="lock-what"][value="message"]');
  await page.fill('#lock-message', 'The spare key is under the blue flowerpot. 🌼');
  await page.click('#do-lock');
  await page.locator('#lock-output').waitFor();
  lockedMessage = await page.inputValue('#locked-message');
  assert.match(lockedMessage, /^-----BEGIN AGE ENCRYPTED FILE-----/);
  assert.equal(lockedMessage.includes('flowerpot'), false);
});

test('an extra padlock slipped into pasted text blocks locking until confirmed', async () => {
  const intruder = await makeKeys();
  await page.fill('#padlocks', `Hi, here's my padlock:\n${padlock}\n\n-- \nSent from my phone ${intruder.recipient}`);
  await page.locator('#multi-box').waitFor();
  assert.match(await page.locator('#multi-warning').textContent(), /2 different padlocks/);
  assert.equal(await page.isChecked('#confirm-multi'), false);
  await page.check('input[name="lock-what"][value="message"]');
  await page.fill('#lock-message', 'for one person only');
  await page.click('#do-lock');
  await page.getByText('2 different people would be able to open this').first().waitFor();
  assert.equal(await page.locator('#lock-output').isVisible(), false, 'nothing may be locked');

  await page.check('#confirm-multi');
  await page.click('#do-lock');
  await page.locator('#lock-output').waitFor();

  // Editing the padlocks resets the confirmation.
  await page.fill('#padlocks', `${padlock}\n${intruder.recipient}\n`);
  assert.equal(await page.isChecked('#confirm-multi'), false);
  // Back to the single, real padlock for the remaining tests.
  await page.fill('#padlocks', padlock);
  assert.equal(await page.locator('#multi-box').isVisible(), false);
});

let notes, lockedPair, lockedVisible;

test('lock a file: by default the locked file gets a neutral name', async () => {
  original = path.join(dir, 'tax return.pdf');
  fs.writeFileSync(original, crypto.randomBytes(300_000));
  await page.check('input[name="lock-what"][value="files"]');
  assert.equal(await page.isChecked('#hide-names'), true);
  await page.setInputFiles('#lock-files', original);
  lockedFile = await saveDownload(() => page.click('#do-lock'));
  assert.match(path.basename(lockedFile), /^locked-[a-z2-9]{6}\.age$/);
  assert.equal(fs.readFileSync(lockedFile).includes('tax return'), false);
  assert.match(await status('lock-status'), /✓ Locked "tax return.pdf"/);
});

test('lock two files at once: one neutral locked file', async () => {
  notes = path.join(dir, 'notes.txt');
  fs.writeFileSync(notes, 'Account numbers are in the green folder.\n');
  await page.setInputFiles('#lock-files', [original, notes]);
  lockedPair = await saveDownload(() => page.click('#do-lock'));
  assert.match(path.basename(lockedPair), /^locked-[a-z2-9]{6}\.age$/);
});

test('with "hide file names" off, the name stays visible', async () => {
  await page.uncheck('#hide-names');
  await page.setInputFiles('#lock-files', notes);
  lockedVisible = await saveDownload(() => page.click('#do-lock'));
  assert.equal(path.basename(lockedVisible), 'notes.txt.age');
  await page.check('#hide-names');
});

test('files locked in the browser open with the same key outside the browser', async () => {
  const key = await readKeyFile(fs.readFileSync(keyFile), PASS);
  const opened = await unlockFile(new Uint8Array(fs.readFileSync(lockedFile)), path.basename(lockedFile), key.identities);
  assert.deepEqual(opened.map((f) => f.name), ['tax return.pdf']);
  assert.ok(Buffer.from(opened[0].bytes).equals(fs.readFileSync(original)));
});

test('unlocking: a wrong passphrase gets a clear message, the right one works', async () => {
  await page.click('#tab-unlock');
  await page.setInputFiles('#key-file', keyFile);
  await page.locator('#key-pass-box').waitFor();
  await page.fill('#key-pass', 'wrong passphrase');
  await page.click('#key-pass-ok');
  await page.getByText("That passphrase didn't work for this key file.").waitFor();
  await page.fill('#key-pass', PASS);
  await page.click('#key-pass-ok');
  await page.getByText('✓ Key ready.').waitFor();
  assert.match(await status('key-status'), new RegExp(`check code ${myCheckCode}`));
});

test('unlock the locked message', async () => {
  await page.check('input[name="unlock-what"][value="message"]');
  // Simulate an email client adding blank lines and Windows line endings.
  await page.fill('#unlock-message', `\n\n${lockedMessage.replaceAll('\n', '\r\n')}\n`);
  await page.click('#do-unlock');
  await page.locator('#unlock-output').waitFor();
  assert.equal(await page.inputValue('#unlocked-message'), 'The spare key is under the blue flowerpot. 🌼');
});

test('unlock the neutrally named file: the real name comes back, byte-for-byte identical', async () => {
  await page.check('input[name="unlock-what"][value="files"]');
  await page.setInputFiles('#unlock-files', lockedFile);
  const out = await saveDownload(() => page.click('#do-unlock'));
  assert.equal(path.basename(out), 'tax return.pdf');
  assert.ok(fs.readFileSync(out).equals(fs.readFileSync(original)));
});

test('unlock the two-file package: both files come back with their names', async () => {
  await page.setInputFiles('#unlock-files', lockedPair);
  const outs = await saveDownloads(2, () => page.click('#do-unlock'));
  assert.deepEqual(outs.map((o) => o.name), ['tax return.pdf', 'notes.txt']);
  assert.ok(fs.readFileSync(outs[0].path).equals(fs.readFileSync(original)));
  assert.ok(fs.readFileSync(outs[1].path).equals(fs.readFileSync(notes)));
});

test('unlock the file locked with its name visible', async () => {
  await page.setInputFiles('#unlock-files', lockedVisible);
  const out = await saveDownload(() => page.click('#do-unlock'));
  assert.equal(path.basename(out), 'notes.txt');
});

test('a locked program file is held back unless you agree', async () => {
  // Lock a ".exe" (the sender's choice of name) with hidden names, so the
  // recipient only learns the name on unlocking.
  const exe = path.join(dir, 'invoice\u202Efdp.exe');
  fs.writeFileSync(exe, 'MZ pretend program');
  await page.click('#tab-lock');
  await page.check('input[name="lock-what"][value="files"]');
  await page.setInputFiles('#lock-files', exe);
  const lockedExe = await saveDownload(() => page.click('#do-lock'));
  await page.click('#tab-unlock');
  await page.check('input[name="unlock-what"][value="files"]');
  await page.setInputFiles('#unlock-files', lockedExe);

  let message = '';
  page.once('dialog', (d) => {
    message = d.message();
    d.dismiss();
  });
  let downloaded = false;
  const onDl = () => (downloaded = true);
  page.on('download', onDl);
  await page.click('#do-unlock');
  await page.getByText('Skipped 1 risky file').waitFor();
  page.off('download', onDl);
  assert.equal(downloaded, false);
  assert.match(message, /could run a program/);
  assert.match(message, /invoicefdp\.exe/, 'the name is shown honestly, without the direction-flipping character');

  page.once('dialog', (d) => d.accept());
  const saved = await saveDownload(() => page.click('#do-unlock'));
  assert.equal(path.basename(saved), 'invoicefdp.exe');
});

test("someone else's key gets a plain-language explanation", async () => {
  const other = await makeKeys();
  const otherKey = path.join(dir, 'other-key.txt');
  fs.writeFileSync(otherKey, keyFileText(other));
  await page.setInputFiles('#key-file', otherKey);
  await page.getByText('✓ Key ready.').waitFor();
  await page.setInputFiles('#unlock-files', lockedFile);
  await page.click('#do-unlock');
  await page.getByText("Your key can't open this. It was probably locked with someone else's padlock.", { exact: false }).waitFor();
});

test('after a refresh, opening the saved key file shows the same padlock again', async () => {
  await page.reload();
  assert.equal(await page.locator('#keys-result').isVisible(), false, 'nothing is remembered between visits');
  await page.setInputFiles('#existing-key-file', keyFile);
  await page.locator('#existing-pass-box').waitFor();
  await page.fill('#existing-pass', PASS);
  await page.click('#existing-pass-ok');
  await page.getByText('✓ This is your padlock.').waitFor();
  assert.equal((await page.locator('#my-padlock').textContent()).trim(), padlock);
  assert.equal(await page.locator('#my-check-code').textContent(), myCheckCode);
  assert.equal(await page.locator('#key-save-card').isVisible(), false, 'no "save your key" step for a key that is already saved');
  // ...and the same key is ready for unlocking, without opening it again.
  await page.click('#tab-unlock');
  assert.match(await status('key-status'), new RegExp(`check code ${myCheckCode}`));
  await page.click('#tab-keys');
});

test('making a new padlock when you already have one asks first', async () => {
  page.once('dialog', (d) => d.dismiss());
  await page.click('#make-keys');
  assert.equal((await page.locator('#my-padlock').textContent()).trim(), padlock, 'cancel keeps the existing padlock');

  page.once('dialog', (d) => {
    assert.match(d.message(), /won't work with the new key/);
    d.accept();
  });
  await page.click('#make-keys');
  await page.waitForFunction((old) => document.getElementById('my-padlock').textContent.trim() !== old, padlock);
  assert.equal(await page.locator('#key-save-card').isVisible(), true, 'a new key must be saved');
});

test('a half-opened key file cannot later replace a new, unsaved key', async () => {
  // Start opening the protected key file (the passphrase box appears)...
  page.once('dialog', (d) => d.accept()); // "you haven't saved the key you just made"
  await page.setInputFiles('#existing-key-file', keyFile);
  await page.locator('#existing-pass-box').waitFor();
  // ...then make a new padlock and key instead.
  const before = (await page.locator('#my-padlock').textContent()).trim();
  page.once('dialog', (d) => d.accept());
  await page.click('#make-keys');
  await page.waitForFunction((old) => document.getElementById('my-padlock').textContent.trim() !== old, before);
  assert.equal(await page.locator('#existing-pass-box').isVisible(), false, 'the old passphrase box is gone');
  assert.equal(await page.inputValue('#existing-pass'), '');
});

test('a cut-off padlock is flagged when pasted, with no check code', async () => {
  await page.click('#tab-lock');
  await page.fill('#padlocks', padlock.slice(0, -5));
  await page.getByText('This padlock is damaged or incomplete').waitFor();
  assert.equal(await page.locator('#padlock-check').isVisible(), false, 'no check code for a damaged padlock');
  assert.doesNotMatch(await status('padlock-status'), /✓/);
  await page.fill('#padlocks', `I was age18 then. ${padlock}`);
  await page.getByText('✓ Padlock found.').waitFor();
});

test('a locked message that holds a file is saved as that file', async () => {
  // A file locked with hidden names, sent as text instead of as a file.
  const [locked] = await lockFiles([{ name: 'plan.pdf', bytes: new Uint8Array([0x25, 0x50, 0x44, 0x46, 0xff, 0x00]) }], [padlock]);
  await page.click('#tab-unlock');
  await page.check('input[name="unlock-what"][value="message"]');
  await page.fill('#unlock-message', armor.encode(locked.bytes));
  const out = await saveDownload(() => page.click('#do-unlock'));
  assert.equal(path.basename(out), 'plan.pdf');
  assert.deepEqual([...fs.readFileSync(out)], [0x25, 0x50, 0x44, 0x46, 0xff, 0x00]);
  assert.equal(await page.locator('#unlock-output').isVisible(), false, 'nothing shown as text');
});

test('tabs work with the arrow keys', async () => {
  await page.focus('#tab-unlock');
  await page.keyboard.press('ArrowRight'); // wraps to the first tab
  assert.equal(await page.getAttribute('#tab-keys', 'aria-selected'), 'true');
  assert.equal(await page.evaluate(() => document.activeElement.id), 'tab-keys');
  assert.equal(await page.getAttribute('#tab-lock', 'tabindex'), '-1');
  await page.keyboard.press('ArrowLeft');
  assert.equal(await page.getAttribute('#tab-unlock', 'aria-selected'), 'true');
  assert.equal(await page.locator('#panel-unlock').isVisible(), true);
});

test('a suggestion stops showing once you type your own, and can be hidden', async () => {
  await page.click('#tab-keys');
  if (!(await page.locator('#key-save-card').isVisible())) {
    page.once('dialog', (d) => d.accept());
    await page.click('#make-keys');
    await page.locator('#key-save-card').waitFor();
  }
  await page.click('#suggest-pass');
  assert.equal(await page.locator('#suggested').isVisible(), true);
  await page.fill('#new-pass', 'my own long passphrase here');
  assert.equal(await page.locator('#suggested').isVisible(), false, 'the suggestion no longer matches');
  await page.click('#suggest-pass');
  await page.click('#hide-suggested');
  assert.equal(await page.locator('#suggested').isVisible(), false);
  assert.equal(await page.locator('#suggested').textContent(), '', 'removed from the page, not just hidden');
});

test('an unlocked message is cleared when switching to files', async () => {
  await page.click('#tab-unlock');
  await page.check('input[name="unlock-what"][value="message"]');
  await page.fill('#unlock-message', lockedMessage);
  await page.click('#do-unlock');
  await page.getByText('✓ Unlocked.').waitFor();
  assert.notEqual(await page.inputValue('#unlocked-message'), '');
  await page.check('input[name="unlock-what"][value="files"]');
  assert.equal(await page.locator('#unlock-output').isVisible(), false);
  assert.equal(await page.inputValue('#unlocked-message'), '');
});

test('many unlocked files are saved together as one zip', async () => {
  const many = Array.from({ length: 8 }, (_, i) => ({ name: `note-${i}.txt`, bytes: new TextEncoder().encode(String(i)) }));
  const [locked] = await lockFiles(many, [padlock]);
  const lockedPath = path.join(dir, 'eight.age');
  fs.writeFileSync(lockedPath, locked.bytes);
  await page.check('input[name="unlock-what"][value="files"]');
  await page.setInputFiles('#unlock-files', lockedPath);
  const out = await saveDownload(() => page.click('#do-unlock'));
  assert.equal(path.basename(out), 'unlocked-files.zip');
  await page.getByText('8 files, saved together').waitFor();
  const inside = unpackFiles(new Uint8Array(fs.readFileSync(out)));
  assert.deepEqual(inside.map((f) => f.name), many.map((f) => f.name));
});

test('the whole session made no network requests at all', () => {
  assert.deepEqual(requests, [], 'including the deliberate fetch and image attempts above, which the policy stopped');
  assert.deepEqual(problems, []);
});
