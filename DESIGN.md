# Design notes

Details for anyone who wants to check how Wardlock works.

## One file, no network

`build.mjs` bundles everything into `dist/wardlock.html`: the code, the styles and
the tab icon. The page makes no network requests, and the tests check that.

It also has a strict Content-Security-Policy. The script and stylesheet are pinned
by hash, and fetch, external images, scripts, frames and form submissions are all
blocked. The only images allowed are `data:` ones, which is just the tab icon.

A policy can't stop a page from navigating somewhere else, so it's a safety net,
not a guarantee. What really matters is that the code never sends anything.

A page can't stop other sites from embedding it, so that's done with headers.
`npm run build` also writes `dist/site/`, which is what wardlock.dev serves
(on Cloudflare Pages). Its `_headers` file adds `frame-ancestors 'none'` and a
few other protective headers. If you host it yourself, send the same headers.

## Keys

- Padlocks are age post-quantum hybrid recipients (`age1pq1...`, ML-KEM-768 + X25519).
- Key files use the same format as `age-keygen`, so `age -d -i` reads them.
- Passphrase protection (on by default) turns the key file into an ordinary
  passphrase-encrypted age file (scrypt). `age -d -i` asks for the passphrase.
- Passphrases must be at least 15 characters. "Suggest a passphrase" picks 6
  random words.

## Check codes

A check code is 20 digits (about 66 bits) derived from the padlock with SHA-256.
It's specific to Wardlock, so other age apps won't show it. Comparing codes by phone
catches a swapped padlock.

If pasted text contains more than one padlock, locking is refused until you
confirm. Otherwise an extra padlock hidden in an email signature could let a second
person open the file.

## Hidden file names

By default, files are packed into an uncompressed zip before locking, so their real
names are inside the encryption. The locked file gets a random name like
`locked-k3x9qa.age`. Timestamps in the zip are fixed at 1980-01-01.

Anyone using the `age` CLI just gets an ordinary `.zip`.

When unpacking, the page only accepts the exact zip layout it writes. Symlinks,
permissions, encryption flags, folder paths, repeated names and overlapping entries
are refused, so other unzip tools always see the same files the page does.

File names are cleaned before saving. Invisible and right-to-left characters are
removed, names are kept under 200 bytes with their real extension, and Windows
device names like `CON` get a prefix. The page asks before saving file types that
can run programs.

More than 5 unlocked files are saved together as one `.zip`, because browsers block
or drop lots of separate downloads.

## Limits of JavaScript

JavaScript can't guarantee constant-time execution or wipe secrets from memory.
Malware or browser extensions on your computer can also read the page.

## Tests

- `test/core.test.js` covers locking and unlocking, key files, padlocks and the zip format.
- `test/browser.test.js` drives the built page in a real browser.
- `test/cli-interop.test.js` checks files against the official `age` tool both
  ways. It's skipped if `age` isn't installed (or set `AGE_BIN`).
