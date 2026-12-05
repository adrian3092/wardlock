# Security policy

Wardlock locks files and messages, so security problems matter more here than
in most projects. Thank you for taking the time to report one.

## Reporting a problem

Please **don't open a public issue** for a security problem. Instead, report it
privately through GitHub:

1. Go to the **Security** tab of this repository.
2. Click **Report a vulnerability**.

Please include what you found, the steps to reproduce it, and what an attacker
could do with it. A small test file or code sample helps a lot.

I'll reply as soon as I can, keep you updated while it's being fixed, and credit
you in the fix unless you'd rather not be named.

## What's in scope

- The page itself (`src/`) and how it's built (`build.mjs`): anything that could
  reveal what was locked, send data off the device, lock files so the wrong person
  can open them, or trick someone into saving or opening something harmful.
- Differences from the official `age` tool, if a file made by one can't be opened,
  or opens differently, with the other.

The encryption itself comes from [typage](https://github.com/FiloSottile/typage)
and the [age](https://age-encryption.org) format. Problems there should be
reported to those projects.

## Known limits

These are already documented in the README and aren't treated as new reports:
JavaScript can't guarantee constant-time execution or wipe secrets from memory,
malware or browser extensions on your computer can see the page, and age doesn't
prove who sent a file.

## Status

Wardlock has **not had a professional security audit yet**. Use it with care for
anything critical.
