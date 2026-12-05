// Builds dist/wardlock.html: one self-contained file with all code inlined.
// A Content-Security-Policy pins the exact script and stylesheet by hash and
// blocks network requests (fetch, images, scripts, styles, frames). It cannot
// stop the page from navigating elsewhere, so it is a safety net, not a
// guarantee: what really matters is that the code itself never sends anything.

import { build } from 'esbuild';
import crypto from 'node:crypto';
import fs from 'node:fs';

const sha256 = (s) => crypto.createHash('sha256').update(s, 'utf8').digest('base64');

const { outputFiles } = await build({
  entryPoints: ['src/app.js'],
  bundle: true,
  format: 'iife',
  target: 'es2022',
  minify: false, // keep the shipped code readable so anyone can audit it
  legalComments: 'inline',
  write: false,
});
// Browsers turn CRLF into LF before hashing inline code for the CSP, so the
// hashes must be computed over LF text, whatever the checkout's line endings.
const lf = (s) => s.replace(/\r\n?/g, '\n');
// A literal "</script" (any case) inside the code would end the inline <script> early.
const script = lf(outputFiles[0].text).replace(/<\/(script)/gi, '<\\/$1');
const style = lf(fs.readFileSync('src/style.css', 'utf8'));
// The stylesheet draws everything itself: no fonts, images or other files.
if (/url\(|@import/i.test(style)) throw new Error('style.css must not load anything (no url() or @import)');
if (/<\/style/i.test(style)) throw new Error('style.css must not contain "</style"');
const typageVersion = JSON.parse(fs.readFileSync('node_modules/age-encryption/package.json', 'utf8')).version;

const csp = [
  "default-src 'none'",
  `script-src 'sha256-${sha256(script)}'`,
  `style-src 'sha256-${sha256(style)}'`,
  // Only for the browser-tab icon, which is embedded in the page as a data: URL.
  // data: images are part of the file itself and can't reach the network;
  // images from anywhere else stay blocked.
  'img-src data:',
  "base-uri 'none'",
  "form-action 'none'",
].join('; ');

let html = lf(fs.readFileSync('src/page.html', 'utf8'));
const fill = (marker, value) => {
  if (!html.includes(marker)) throw new Error(`template marker ${marker} missing`);
  html = html.replace(marker, () => value);
};
fill('<!--CSP-->', `<meta http-equiv="Content-Security-Policy" content="${csp}">`);
fill('/*STYLE*/', style);
fill('//SCRIPT', script);
fill('<!--TYPAGE_VERSION-->', typageVersion);
// The browser-tab icon: assets/logo.svg, embedded in the page as a data: URL.
const logo = lf(fs.readFileSync('assets/logo.svg', 'utf8')).replace(/\n\s*/g, ' ').trim();
if (/href|url\((?!#)|<script|@import/i.test(logo)) throw new Error('assets/logo.svg must be self-contained');
fill('<!--FAVICON-->', `<link rel="icon" href="data:image/svg+xml,${encodeURIComponent(logo)}">`);
fs.mkdirSync('dist', { recursive: true });
fs.writeFileSync('dist/wardlock.html', html);

const digest = crypto.createHash('sha256').update(html).digest('hex');
console.log(`dist/wardlock.html  ${(html.length / 1024).toFixed(0)} KiB  typage ${typageVersion}`);
console.log(`sha256 ${digest}`);

// dist/site: what gets published at wardlock.dev (Cloudflare Pages).
// _headers adds what a page can't set for itself: no embedding in other sites.
fs.rmSync('dist/site', { recursive: true, force: true });
fs.mkdirSync('dist/site');
fs.writeFileSync('dist/site/index.html', html);
fs.writeFileSync('dist/site/wardlock.html', html);
fs.writeFileSync('dist/site/sha256.txt', `${digest}  wardlock.html\n`);
fs.writeFileSync(
  'dist/site/_headers',
  [
    '/*',
    "  Content-Security-Policy: frame-ancestors 'none'",
    '  X-Frame-Options: DENY',
    '  X-Content-Type-Options: nosniff',
    '  Referrer-Policy: no-referrer',
    '  Cross-Origin-Opener-Policy: same-origin',
    '  Permissions-Policy: camera=(), microphone=(), geolocation=(), interest-cohort=()',
    // Stops the host from rewriting the page (e.g. injecting analytics scripts).
    '  Cache-Control: public, max-age=0, must-revalidate, no-transform',
    // The download link. Cloudflare serves wardlock.html at /wardlock.
    '/wardlock',
    '  Content-Disposition: attachment; filename="wardlock.html"',
    '/wardlock.html',
    '  Content-Disposition: attachment; filename="wardlock.html"',
    '',
  ].join('\n'),
);
