// All age logic for the page lives here, so the same code is used by the page
// and by the tests. Everything cryptographic is done by typage
// (the official TypeScript age implementation); this file only arranges calls.

import { Decrypter, Encrypter, armor, generateHybridIdentity, identityToRecipient } from 'age-encryption';
import { packFiles, safeName, unpackFiles } from './zip.js';
import { WORDS } from './words.js';

const ARMOR_BEGIN = '-----BEGIN AGE ENCRYPTED FILE-----';
const BINARY_MAGIC = 'age-encryption.org/v1\n';

export class FriendlyError extends Error {}

const enc = new TextEncoder();
const dec = new TextDecoder();

// The start of the file, after an optional UTF-8 byte-order mark (added by
// some Windows editors) and any amount of leading whitespace.
function head(bytes, n = 64) {
  let i = bytes[0] === 0xef && bytes[1] === 0xbb && bytes[2] === 0xbf ? 3 : 0;
  while (i < bytes.length && (bytes[i] === 0x20 || (bytes[i] >= 0x09 && bytes[i] <= 0x0d))) i++;
  return dec.decode(bytes.subarray(i, i + n));
}

/** Is this an age file (binary or armored text)? */
export function looksEncrypted(bytes) {
  const h = head(bytes);
  return h.startsWith(BINARY_MAGIC) || h.startsWith(ARMOR_BEGIN);
}

function toAgeBytes(bytes) {
  return head(bytes).startsWith(ARMOR_BEGIN) ? armor.decode(dec.decode(bytes).trim() + '\n') : bytes;
}

// age1pq1: post-quantum hybrid padlocks. age1tagpq1: post-quantum hybrid
// padlocks whose key lives on a hardware security key (via an age plugin).
export const isPostQuantum = (recipient) => recipient.startsWith('age1pq1') || recipient.startsWith('age1tagpq1');

// ---------------------------------------------------------------------------
// Keys
// ---------------------------------------------------------------------------

/** Make a new post-quantum key pair. */
export async function makeKeys() {
  const identity = await generateHybridIdentity();
  const recipient = await identityToRecipient(identity);
  return { identity, recipient };
}

/** The key file, in the same format age-keygen writes, so the age CLI can use it. */
export function keyFileText({ identity, recipient }, now = new Date()) {
  return `# created: ${now.toISOString().replace(/\.\d{3}Z$/, 'Z')}\n# public key: ${recipient}\n${identity}\n`;
}

export const MIN_PASSPHRASE_LENGTH = 15;

/** Check a new passphrase and its confirmation; throws a FriendlyError if unsuitable. */
export function checkNewPassphrase(passphrase, again) {
  // A stray space at either end is invisible and easy to leave off later.
  if (passphrase !== passphrase.trim()) {
    throw new FriendlyError("Your passphrase starts or ends with a space. Please remove it: it's easy to forget later.");
  }
  if (passphrase.length < MIN_PASSPHRASE_LENGTH) {
    throw new FriendlyError(
      `Please use a longer passphrase: at least ${MIN_PASSPHRASE_LENGTH} characters, such as 4 or more random words. Or press "Suggest a passphrase".`,
    );
  }
  if (passphrase !== again) throw new FriendlyError("The two passphrases don't match.");
}

/** Six words chosen uniformly at random from WORDS (about 47 bits). */
export function suggestPassphrase(count = 6) {
  const limit = Math.floor(65536 / WORDS.length) * WORDS.length; // reject to avoid bias
  const words = [];
  while (words.length < count) {
    for (const r of globalThis.crypto.getRandomValues(new Uint16Array(count))) {
      if (r < limit && words.length < count) words.push(WORDS[r % WORDS.length]);
    }
  }
  return words.join('-');
}

/**
 * Optionally protect a key file with a passphrase. The result is an ordinary
 * passphrase-encrypted age file (armored text), which the age CLI also accepts
 * with `age -d -i`.
 */
export async function protectKeyFile(text, passphrase) {
  if (!passphrase) throw new FriendlyError('Please choose a passphrase.');
  const e = new Encrypter();
  e.setPassphrase(passphrase);
  return armor.encode(await e.encrypt(text));
}

/**
 * Does this key file need a passphrase before it can be used? Only true for
 * passphrase-locked age files (an "scrypt" stanza), not for files locked with
 * a padlock, which aren't key files at all.
 */
export function keyFileIsProtected(bytes) {
  if (!looksEncrypted(bytes)) return false;
  try {
    // A passphrase-locked age file has exactly one stanza, and it's scrypt.
    return dec.decode(toAgeBytes(bytes).subarray(0, 64)).startsWith(`${BINARY_MAGIC}-> scrypt `);
  } catch {
    return false; // damaged; readKeyFile explains
  }
}

/**
 * Read a key file (plain or passphrase-protected) and return its secret keys
 * plus the matching padlocks.
 */
export async function readKeyFile(bytes, passphrase) {
  let text;
  if (looksEncrypted(bytes)) {
    try {
      toAgeBytes(bytes);
    } catch {
      throw new FriendlyError('This key file is damaged or incomplete: part of it is missing or changed. Try your backup copy.');
    }
  }
  if (looksEncrypted(bytes) && !keyFileIsProtected(bytes)) {
    throw new FriendlyError("This is a locked file, not a key file. Please pick your key file (it's usually called my-secret-key).");
  }
  if (keyFileIsProtected(bytes)) {
    if (!passphrase) throw new FriendlyError('This key file is protected. Please type its passphrase.');
    const d = new Decrypter();
    d.addPassphrase(passphrase);
    try {
      text = await d.decrypt(toAgeBytes(bytes), 'text');
    } catch {
      throw new FriendlyError("That passphrase didn't work for this key file.");
    }
  } else {
    text = dec.decode(bytes);
  }
  const identities = [
    ...new Set(
      text
        .split(/\r?\n/)
        .map((l) => l.trim())
        .filter((l) => l.startsWith('AGE-SECRET-KEY-')),
    ),
  ];
  if (identities.length === 0) {
    throw new FriendlyError("This doesn't look like a key file. It should contain a line starting with AGE-SECRET-KEY-.");
  }
  const recipients = [];
  for (const id of identities) {
    try {
      recipients.push(await identityToRecipient(id));
    } catch {
      throw new FriendlyError('This key file is damaged: one of its keys could not be read.');
    }
  }
  return { identities, recipients };
}

/**
 * Pull padlocks (age1... recipients) out of whatever the user pasted or
 * loaded: a bare padlock, a key-file-style comment, or a list.
 */
export function findPadlocks(text) {
  const found = text.match(/\bage1[02-9ac-hj-np-z]+(?:1[02-9ac-hj-np-z]+)*\b/g) ?? [];
  const padlocks = [];
  for (const candidate of new Set(found)) {
    if (isValidRecipient(candidate)) {
      padlocks.push(candidate);
    } else if (isPostQuantum(candidate)) {
      // Looks like a padlock, but its built-in checksum is wrong: usually cut off when copying.
      throw new FriendlyError(
        'This padlock is damaged or incomplete: part of it is missing or changed. Please copy all of it again, or ask for a padlock file.',
      );
    }
    // Anything else (such as "age18" in ordinary text) isn't a padlock: ignore it.
  }
  if (padlocks.length === 0) {
    throw new FriendlyError("I couldn't find a padlock here. A padlock is a long code starting with age1pq1.");
  }
  return padlocks;
}

// Let typage check the code properly (length, checksum, key encoding).
function isValidRecipient(candidate) {
  try {
    new Encrypter().addRecipient(candidate);
    return true;
  } catch {
    return false;
  }
}

/**
 * A short code to read aloud so two people can confirm a padlock wasn't
 * swapped in transit: 20 digits (about 66 bits) derived from the padlock.
 * Faking a padlock with the same code would take around 10^20 attempts.
 */
export async function checkCode(padlock) {
  // The label below is a fixed part of the check-code format, from before the
  // app was named Wardlock. Changing it would change every check code.
  const digest = await globalThis.crypto.subtle.digest('SHA-256', enc.encode(`quantum-safe-lockbox check code v1\n${padlock}`));
  const dv = new DataView(digest);
  const groups = [];
  for (let i = 0; i < 5; i++) groups.push(String(dv.getUint32(i * 4) % 10000).padStart(4, '0'));
  return groups.join(' ');
}

// ---------------------------------------------------------------------------
// Locking and unlocking
// ---------------------------------------------------------------------------

/**
 * Thrown when more than one padlock was given without explicit permission:
 * an extra padlock slipped into pasted text would otherwise silently give a
 * second person the ability to open the file.
 */
export class MultiplePadlocksError extends FriendlyError {}

/** Check padlocks the way locking will, without locking anything. Throws a FriendlyError. */
export function checkPadlocks(padlocks, options) {
  makeEncrypter(padlocks, options);
}

function makeEncrypter(padlocks, { allowMultiple = false } = {}) {
  // With no padlock at all, the result could never be opened by anyone.
  if (!Array.isArray(padlocks) || padlocks.length === 0) {
    throw new FriendlyError("Please paste the padlock of the person you're locking this for.");
  }
  if (padlocks.some((p) => p.startsWith('age1tag'))) {
    throw new FriendlyError(
      "One of these padlocks belongs to a hardware security key. This page can't lock for those yet: please use the age command-line tool, or ask for an ordinary padlock (age1pq1...).",
    );
  }
  const pq = padlocks.filter(isPostQuantum);
  if (pq.length !== padlocks.length) {
    throw new FriendlyError(
      "One of these padlocks is an older kind that isn't protected against quantum computers. Ask that person to make a new key with this page (or with age 1.3 or newer).",
    );
  }
  if (padlocks.length > 1 && !allowMultiple) {
    throw new MultiplePadlocksError(
      `There are ${padlocks.length} different padlocks here, so ${padlocks.length} different people would be able to open this. If that's what you want, tick the box to confirm. If you expected only one, someone may have slipped in an extra padlock.`,
    );
  }
  const e = new Encrypter();
  for (const p of padlocks) {
    try {
      e.addRecipient(p);
    } catch {
      throw new FriendlyError('One of these padlocks is damaged or mistyped. Please copy it again.');
    }
  }
  return e;
}

/**
 * Lock a file (bytes) so only the padlocks' owners can open it. Returns binary
 * age. More than one padlock needs { allowMultiple: true }.
 */
export async function lockBytes(bytes, padlocks, options) {
  return makeEncrypter(padlocks, options).encrypt(bytes);
}

// File types that can run programs or scripts when opened.
const RISKY_EXTENSIONS = new Set(
  `exe com bat cmd scr pif msi msix msixbundle msp mst appx appxbundle application gadget cpl dll sys drv ocx inf reg
   js jse mjs vbs vbe wsf wsh wsc ps1 psm1 psd1 ps1xml ps2 psc1 hta html htm xhtml shtml mht mhtml svg xml xsl
   lnk url scf website library-ms settingcontent-ms jar jnlp chm hlp iso img vhd vhdx
   docm dotm xlsm xltm xlam pptm potm ppam ppsm sldm sh bash zsh command py pyw pl rb php
   cjs ws msc xll wll rdp appref-ms search-ms searchconnector-ms diagcab iqy slk one
   dmg pkg mpkg app terminal webloc inetloc scpt applescript workflow
   desktop appimage deb rpm run
   accdb accde accdr mdb mde ade adp vsto xbap msu xla ppa vsdm vssm vstm xslt theme themepack
   sparseimage sparsebundle action osax war ear`.split(/\s+/),
);

/** Could opening this file run a program? (Judged by its extension.) */
export function isRiskyName(name) {
  const m = /\.([^.]+)$/.exec(safeName(name).toLowerCase());
  return m ? RISKY_EXTENSIONS.has(m[1]) : false;
}

function randomTag() {
  const alphabet = 'abcdefghijkmnpqrstuvwxyz23456789';
  return Array.from(globalThis.crypto.getRandomValues(new Uint8Array(6)), (b) => alphabet[b % 32]).join('');
}

/**
 * Lock files ([{ name, bytes }]) for the padlocks. With hideNames (the
 * default), all files are packed together with their real names inside the
 * encryption, and the single locked file gets a neutral name. Without it, each
 * file is locked separately as "<name>.age". Returns [{ name, bytes }].
 */
export const MAX_FILES = 1000;

export async function lockFiles(files, padlocks, { hideNames = true, allowMultiple = false } = {}) {
  if (files.length === 0) throw new FriendlyError('Please choose at least one file to lock.');
  if (files.length > MAX_FILES) throw new FriendlyError(`Please lock at most ${MAX_FILES} files at a time.`);
  const options = { allowMultiple };
  makeEncrypter(padlocks, options); // check the padlocks before doing any work
  if (hideNames) {
    return [{ name: `locked-${randomTag()}.age`, bytes: await lockBytes(packFiles(files), padlocks, options) }];
  }
  const out = [];
  for (const f of files) out.push({ name: `${safeName(f.name)}.age`, bytes: await lockBytes(f.bytes, padlocks, options) });
  return out;
}

/**
 * Unlock one locked file. Returns [{ name, bytes }]: the original files (with
 * their real names) if names were hidden, otherwise the single file.
 */
export async function unlockFile(bytes, lockedName, identities) {
  const plain = await unlock(bytes, identities);
  let files;
  try {
    files = unpackFiles(plain);
  } catch {
    throw new FriendlyError('This file opened, but what was inside is damaged.');
  }
  if (files) return files;
  const name = /\.age$/i.test(lockedName) && lockedName.length > 4 ? lockedName.slice(0, -4) : `unlocked-${lockedName}`;
  return [{ name: safeName(name), bytes: plain }];
}

/**
 * Unlock a pasted locked message. Returns { text } for a typed message, or
 * { files: [{ name, bytes }] } when it held files (a package from this page,
 * or anything that isn't text).
 */
export async function unlockMessage(text, identities) {
  const plain = await unlock(text, identities);
  let files;
  try {
    files = unpackFiles(plain);
  } catch {
    throw new FriendlyError('This message opened, but what was inside is damaged.');
  }
  if (files) return { files };
  try {
    return { text: new TextDecoder('utf-8', { fatal: true }).decode(plain) };
  } catch {
    return { files: [{ name: 'unlocked-file', bytes: plain }] };
  }
}

/** Lock a typed message. Returns armored text, safe to paste into an email or chat. */
export async function lockText(message, padlocks, options) {
  return armor.encode(await makeEncrypter(padlocks, options).encrypt(message));
}

/** Unlock a locked file or pasted locked message. Returns bytes. */
export async function unlock(input, identities) {
  const bytes = typeof input === 'string' ? enc.encode(input.trim() + '\n') : input;
  if (!looksEncrypted(bytes)) {
    throw new FriendlyError(
      typeof input === 'string'
        ? "This doesn't look like a locked message. It should start with -----BEGIN AGE ENCRYPTED FILE-----."
        : "This doesn't look like a locked file. Locked files usually end in .age.",
    );
  }
  let ageBytes;
  try {
    ageBytes = toAgeBytes(bytes);
  } catch {
    throw new FriendlyError('This locked message is damaged or incomplete. Make sure you copied all of it, including the BEGIN and END lines.');
  }
  const d = new Decrypter();
  for (const id of identities) d.addIdentity(id);
  try {
    return await d.decrypt(ageBytes);
  } catch (e) {
    if (/no identity matched/i.test(String(e?.message))) {
      throw new FriendlyError("Your key can't open this. It was probably locked with someone else's padlock.");
    }
    throw new FriendlyError('This file could not be opened. It may be damaged or may have been changed.');
  }
}
