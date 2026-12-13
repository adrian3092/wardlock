<img src="assets/logo.svg" width="64" height="64" alt="Wardlock logo">

# Wardlock

Lock files and messages so only one person can open them. It's a single web page
that works offline, and the encryption is post-quantum.

[![CI](https://img.shields.io/github/actions/workflow/status/adrian3092/wardlock/ci.yml?branch=main&style=flat-square&label=CI)](https://github.com/adrian3092/wardlock/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/adrian3092/wardlock?style=flat-square&label=release)](https://github.com/adrian3092/wardlock/releases/latest)
[![License: MIT](https://img.shields.io/github/license/adrian3092/wardlock?style=flat-square)](LICENSE)

I wanted a way to securely encrypt files and messages and share them, while being
future-proof against quantum computers.

**Use it:** [wardlock.dev](https://wardlock.dev). To use it offline, download
`wardlock.html` from the [latest release](https://github.com/adrian3092/wardlock/releases/latest)
(or [wardlock.dev/wardlock](https://wardlock.dev/wardlock)) and open it in your browser.
Its sha256 is in [sha256.txt](https://wardlock.dev/sha256.txt).

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/screenshots/lock-dark.png">
  <img alt="Wardlock's Lock tab showing a post-quantum padlock, check code verification, and hidden file names option" src="assets/screenshots/lock-light.png">
</picture>

## How it works

You make a **padlock** and a **key**. You give the padlock to anyone. They use it
to lock files for you, and only your key can open them.

1. **My padlock & key:** make your padlock and key, save your key file somewhere safe, and copy or save your padlock (`my-padlock.txt`).
2. **Lock:** paste someone's padlock (or drop their padlock file onto the box), pick some files or type a message, click Lock.
3. **Unlock:** open your key file, pick the locked file (or paste the message), click Unlock.

Each padlock has a short check code. If you read it to the other person over the
phone and it matches, you know nobody swapped the padlock on the way.

## Under the hood

It's [age](https://age-encryption.org) with post-quantum keys (ML-KEM-768 + X25519),
using [typage](https://github.com/FiloSottile/typage), the official TypeScript
implementation. I didn't write any crypto myself.

A padlock is an age recipient (`age1pq1...`) and a key file is an age identity, so
everything works with the `age` command-line tool (1.3 or newer):

```sh
age -d -i my-secret-key.txt locked-k3x9qa.age > out.zip
```

More detail is in [DESIGN.md](DESIGN.md).

## Verifying `wardlock.html`

A web page is only as trustworthy as the file you load. To make checking it practical:

- **Signed CI provenance:** tagged [GitHub Releases](https://github.com/adrian3092/wardlock/releases) are built in GitHub Actions and ship with `sha256.txt` and [GitHub Artifact Attestations](https://docs.github.com/en/actions/security-for-github-actions/using-artifact-attestations/using-artifact-attestations-to-establish-provenance-for-builds). You can verify any downloaded copy—whether from Releases or `wardlock.dev/wardlock`—came unmodified from a public build of this repository:

  ```sh
  gh attestation verify wardlock.html --repo adrian3092/wardlock
  ```

- **Reproducible & readable:** `npm ci && npm run build` produces a deterministic `dist/wardlock.html` whose SHA-256 matches the release and `wardlock.dev/sha256.txt`. The bundled JavaScript is intentionally **unminified** so you can inspect it directly in a text editor.
- **No network requests:** the page pins its inline script and stylesheet by SHA-256 in a strict `Content-Security-Policy` (`default-src 'none'`) and the test suite verifies zero outbound requests.

## Building it

```sh
npm ci
npm run build    # writes dist/wardlock.html (and dist/site/), prints its sha256
npm test
```

The tests run the built page in Edge (or Chrome with `BROWSER_CHANNEL=chrome`). If
`age` is installed, they also check files against it in both directions.

## Limits

- Not professionally audited yet. Be careful using it for anything critical.
- Everything happens in memory, so files are capped at 1 GB.
- Padlocks are long (about 2,000 characters, inherent to ML-KEM-768). Fine for email,
  annoying to paste in texts—use **Save padlock as a file** to send `my-padlock.txt`
  as an attachment instead, and drop it onto the Lock tab to open.
- age has no signatures, so a locked file doesn't prove who sent it.
- Keep a verified local copy of `wardlock.html` for sensitive use rather than relying
  on a live website.

Found a security problem? See [SECURITY.md](SECURITY.md).

## License

MIT
