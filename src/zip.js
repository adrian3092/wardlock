// Minimal "stored" (uncompressed) ZIP writer and reader, used to hide file
// names: the real names go inside the encrypted file instead of on it.
//
// The output is a standard ZIP that any unzip tool opens (so people using the
// age command-line tool get a normal .zip). The reader only accepts packages
// written by packFiles (identified by the ZIP comment); anything else is left
// alone and returned as-is by the caller.

// A fixed part of the package format, from before the app was named Wardlock.
// Changing it would stop existing locked packages from unpacking.
const MARKER = 'Quantum-Safe Lockbox package v1';
const DOS_DATE_1980_01_01 = (0 << 9) | (1 << 5) | 1; // fixed: don't leak file times
const MAX_ENTRIES = 1000; // more than enough for people; stops "thousands of downloads" tricks

const enc = new TextEncoder();
const MARKER_BYTES = enc.encode(MARKER);

let crcTable;
function crc32(bytes) {
  if (!crcTable) {
    crcTable = new Uint32Array(256);
    for (let n = 0; n < 256; n++) {
      let c = n;
      for (let k = 0; k < 8; k++) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
      crcTable[n] = c >>> 0;
    }
  }
  let c = 0xffffffff;
  for (let i = 0; i < bytes.length; i++) c = crcTable[(c ^ bytes[i]) & 0xff] ^ (c >>> 8);
  return (c ^ 0xffffffff) >>> 0;
}

function concat(parts) {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let off = 0;
  for (const p of parts) {
    out.set(p, off);
    off += p.length;
  }
  return out;
}

/**
 * Make a file name safe to save and honest to display: no folders, no
 * characters Windows rejects, no invisible or text-direction characters (which
 * can make "invoice[RLO]fdp.exe" display as "invoiceexe.pdf"), and no long runs
 * of spaces that push the real extension out of sight.
 */
// Characters that display as nothing or as blank space. \p{Cf} covers format
// characters (zero-width, bidirectional controls, Unicode tags U+E0000..);
// the rest are blank-looking letters and fillers that aren't in \p{Cf}.
const INVISIBLE = /[\p{Cf}\u034f\u115f\u1160\u17b4\u17b5\u180b-\u180f\u2800\u3164\ufe00-\ufe0f\uffa0\u{e0100}-\u{e01ef}]/gu;
// File systems limit names to 255 bytes (Linux, macOS) or 255 UTF-16 units
// (Windows). 200 UTF-8 bytes stays inside both, with room for " (2)".
const MAX_NAME_BYTES = 200;
const trimEnds = (s) => s.replace(/^[.\s]+|[.\s]+$/g, '');
// Names Windows reserves for devices, with or without an extension ("CON.txt").
const RESERVED = /^(con|prn|aux|nul|com[0-9¹²³]|lpt[0-9¹²³])(\.|$)/i;

// Split a name into its stem and its real extension (up to 20 characters, so
// long ones like ".searchconnector-ms" survive).
function splitExt(name) {
  const ext = /\.[^.\s]{1,20}$/u.exec(name)?.[0] ?? '';
  return [name.slice(0, name.length - ext.length), ext];
}

// Join stem and extension, shortening the stem (never mid-character) to fit.
function fit(stem, ext) {
  const chars = [...stem];
  const budget = MAX_NAME_BYTES - enc.encode(ext).length;
  while (chars.length && enc.encode(chars.join('')).length > budget) chars.pop();
  return trimEnds(chars.join('')) + ext;
}

export function safeName(name) {
  const base = String(name).normalize('NFC').split(/[\\/]/).pop();
  let cleaned = trimEnds(
    base
      .replace(INVISIBLE, '')
      .replace(/\s+/g, ' ')
      .replace(/[\u0000-\u001f\u007f-\u009f<>:"|?*]/g, '_'),
  );
  if (RESERVED.test(cleaned)) cleaned = `_${cleaned}`;
  if (enc.encode(cleaned).length > MAX_NAME_BYTES) cleaned = fit(...splitExt(cleaned));
  return trimEnds(cleaned) || 'file';
}

/**
 * Safe names for a list of files, with no two the same (ignoring case, as
 * Windows does): a repeated "report.pdf" becomes "report (2).pdf".
 */
export function uniqueNames(names) {
  const used = new Set();
  return names.map((original) => {
    let name = safeName(original);
    const [stem, ext] = splitExt(name);
    for (let n = 2; used.has(name.toLowerCase()); n++) name = fit(`${stem} (${n})`, ext);
    used.add(name.toLowerCase());
    return name;
  });
}

/** Pack files ([{ name, bytes }]) into one stored ZIP. */
export function packFiles(files) {
  if (files.length === 0 || files.length > MAX_ENTRIES) throw new Error('bad number of files');
  const local = [];
  const central = [];
  let offset = 0;
  const names = uniqueNames(files.map((f) => f.name));
  for (const [i, { bytes }] of files.entries()) {
    const n = enc.encode(names[i]);
    const crc = crc32(bytes);

    const lh = new DataView(new ArrayBuffer(30));
    lh.setUint32(0, 0x04034b50, true); // local file header
    lh.setUint16(4, 20, true); // version needed
    lh.setUint16(6, 0x0800, true); // flags: UTF-8 names
    lh.setUint16(8, 0, true); // method: stored
    lh.setUint16(10, 0, true); // time
    lh.setUint16(12, DOS_DATE_1980_01_01, true);
    lh.setUint32(14, crc, true);
    lh.setUint32(18, bytes.length, true);
    lh.setUint32(22, bytes.length, true);
    lh.setUint16(26, n.length, true);
    lh.setUint16(28, 0, true);
    local.push(new Uint8Array(lh.buffer), n, bytes);

    const ch = new DataView(new ArrayBuffer(46));
    ch.setUint32(0, 0x02014b50, true); // central directory header
    ch.setUint16(4, 20, true);
    ch.setUint16(6, 20, true);
    ch.setUint16(8, 0x0800, true);
    ch.setUint16(10, 0, true);
    ch.setUint16(12, 0, true);
    ch.setUint16(14, DOS_DATE_1980_01_01, true);
    ch.setUint32(16, crc, true);
    ch.setUint32(20, bytes.length, true);
    ch.setUint32(24, bytes.length, true);
    ch.setUint16(28, n.length, true);
    ch.setUint32(42, offset, true);
    central.push(new Uint8Array(ch.buffer), n);

    offset += 30 + n.length + bytes.length;
    if (offset > 0xffffffff) throw new Error('package too large');
  }
  const cd = concat(central);
  const end = new DataView(new ArrayBuffer(22));
  end.setUint32(0, 0x06054b50, true); // end of central directory
  end.setUint16(8, files.length, true);
  end.setUint16(10, files.length, true);
  end.setUint32(12, cd.length, true);
  end.setUint32(16, offset, true);
  end.setUint16(20, MARKER_BYTES.length, true);
  return concat([...local, cd, new Uint8Array(end.buffer), MARKER_BYTES]);
}

/**
 * Unpack a package made by packFiles. Returns [{ name, bytes }], or null if
 * these bytes aren't such a package. Throws if it is one but it's damaged.
 */
export function unpackFiles(bytes) {
  const endAt = bytes.length - MARKER_BYTES.length - 22;
  if (endAt < 0) return null;
  const tail = bytes.subarray(bytes.length - MARKER_BYTES.length);
  if (!tail.every((b, i) => b === MARKER_BYTES[i])) return null;
  const dv = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  if (dv.getUint32(endAt, true) !== 0x06054b50 || dv.getUint16(endAt + 20, true) !== MARKER_BYTES.length) return null;

  const fail = (why) => {
    throw new Error(`damaged package: ${why}`);
  };
  const count = dv.getUint16(endAt + 10, true);
  const cdSize = dv.getUint32(endAt + 12, true);
  const cdStart = dv.getUint32(endAt + 16, true);
  if (count === 0 || count > MAX_ENTRIES) fail('number of files');
  if (cdStart + cdSize !== endAt) fail('directory position');
  // A single-part archive, exactly as packFiles writes it.
  if (dv.getUint16(endAt + 4, true) !== 0 || dv.getUint16(endAt + 6, true) !== 0 || dv.getUint16(endAt + 8, true) !== count) {
    fail('multi-part archive');
  }

  const dec = new TextDecoder('utf-8', { fatal: true });
  const files = [];
  const seen = new Set();
  let p = cdStart;
  // Files must be laid out one after another, exactly as packFiles writes
  // them. This rejects packages where many entries point at the same data,
  // which would turn a small file into a huge amount of memory and downloads.
  let expectedLocalAt = 0;
  for (let i = 0; i < count; i++) {
    if (p + 46 > endAt || dv.getUint32(p, true) !== 0x02014b50) fail('directory entry');
    const method = dv.getUint16(p + 10, true);
    const crc = dv.getUint32(p + 16, true);
    const size = dv.getUint32(p + 20, true);
    const nameLen = dv.getUint16(p + 28, true);
    const extraLen = dv.getUint16(p + 30, true);
    const commentLen = dv.getUint16(p + 32, true);
    const localAt = dv.getUint32(p + 42, true);
    if (method !== 0 || size !== dv.getUint32(p + 24, true)) fail('unsupported entry');
    // packFiles never writes extra fields or per-file comments; refusing them
    // leaves no room to hide anything outside what this reader checks.
    if (extraLen !== 0 || commentLen !== 0) fail('unexpected extra data');
    // Plain files only, written by the same kind of tool as packFiles: no
    // encryption flag, no Unix permissions or symlinks, no special attributes.
    // Other unzip tools act on these fields even though this page doesn't.
    if (
      dv.getUint16(p + 4, true) !== 20 || // version made by: MS-DOS, 2.0
      dv.getUint16(p + 6, true) !== 20 || // version needed
      dv.getUint16(p + 8, true) !== 0x0800 || // flags: UTF-8 name only
      dv.getUint16(p + 34, true) !== 0 || // disk number
      dv.getUint16(p + 36, true) !== 0 || // internal attributes
      dv.getUint32(p + 38, true) !== 0 // external attributes (permissions, symlinks)
    ) {
      fail('unexpected file attributes');
    }
    if (nameLen === 0 || p + 46 + nameLen > endAt) fail('directory entry');
    const nameBytes = bytes.subarray(p + 46, p + 46 + nameLen);
    const name = dec.decode(nameBytes);
    // No folders, ".." or control characters, and no repeats: other unzip
    // tools would create folders, write outside the target, or overwrite.
    // (Names are still cleaned with safeName before this page shows them.)
    if (/[\\/\u0000-\u001f]/.test(name) || /^\.{1,2}$/.test(name)) fail('unsafe file name');
    if (seen.has(name.toLowerCase())) fail('repeated file name');
    seen.add(name.toLowerCase());
    p += 46 + nameLen;

    if (localAt !== expectedLocalAt) fail('file layout');
    if (localAt + 30 > cdStart || dv.getUint32(localAt, true) !== 0x04034b50) fail('file header');
    // The local header must say exactly what the directory says, so every zip
    // tool sees the same name and contents this page does.
    if (
      dv.getUint16(localAt + 4, true) !== 20 || // version needed
      dv.getUint16(localAt + 6, true) !== 0x0800 || // flags: UTF-8 name only (not encrypted)
      dv.getUint16(localAt + 8, true) !== method ||
      dv.getUint32(localAt + 14, true) !== crc ||
      dv.getUint32(localAt + 18, true) !== size ||
      dv.getUint32(localAt + 22, true) !== size ||
      dv.getUint16(localAt + 26, true) !== nameLen ||
      dv.getUint16(localAt + 28, true) !== 0
    ) {
      fail('file header mismatch');
    }
    const dataAt = localAt + 30 + nameLen;
    if (dataAt + size > cdStart) fail('file data');
    if (!bytes.subarray(localAt + 30, dataAt).every((b, j) => b === nameBytes[j])) fail('file name mismatch');
    expectedLocalAt = dataAt + size;
    const data = bytes.subarray(dataAt, dataAt + size); // a view, not a copy: halves peak memory
    if (crc32(data) !== crc) fail('checksum');
    files.push({ name, bytes: data });
  }
  if (p !== endAt) fail('directory size');
  if (expectedLocalAt !== cdStart) fail('unexpected data');
  // Clean names (and keep them distinct after cleaning) before anyone sees them.
  const clean = uniqueNames(files.map((f) => f.name));
  return files.map((f, i) => ({ name: clean[i], bytes: f.bytes }));
}
