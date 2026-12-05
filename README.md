<img src="assets/logo.svg" width="64" height="64" alt="Wardlock logo">

# Wardlock

Lock files and messages so only one person can open them. It's a single web page
that works offline, and the encryption is post-quantum.

I wanted a way to securely encrypt files and messages and share them, while being
future-proof against quantum computers.

**Use it:** [wardlock.dev](https://wardlock.dev). To use it offline, download
[wardlock.html](https://wardlock.dev/wardlock) and open it in your browser.
Its sha256 is in [sha256.txt](https://wardlock.dev/sha256.txt).

## How it works

You make a **padlock** and a **key**. You give the padlock to anyone. They use it
to lock files for you, and only your key can open them.

1. **My padlock & key:** make your padlock and key, and save the key file somewhere safe.
2. **Lock:** paste someone's padlock, pick some files or type a message, click Lock.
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

## Building it

```sh
npm install
npm run build    # writes dist/wardlock.html (and dist/site/), prints its sha256
npm test
```

The tests run the built page in Edge (or Chrome with `BROWSER_CHANNEL=chrome`). If
`age` is installed, they also check files against it in both directions.

## Limits

- Not professionally audited yet. Be careful using it for anything critical.
- Everything happens in memory, so files are capped at 1 GB.
- Padlocks are long (about 2,000 characters). Fine for email, annoying for texts.
- age has no signatures, so a locked file doesn't prove who sent it.
- A web page is only as trustworthy as where you got it. Keep a local copy whose
  sha256 matches the published one.

Found a security problem? See [SECURITY.md](SECURITY.md).

## License

MIT
