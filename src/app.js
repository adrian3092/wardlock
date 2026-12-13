// Page behaviour. All cryptography is in core.js (which uses typage).
import {
  FriendlyError,
  checkCode,
  checkPadlocks,
  checkNewPassphrase,
  isRiskyName,
  suggestPassphrase,
  findPadlocks,
  isPostQuantum,
  keyFileIsProtected,
  keyFileText,
  lockFiles,
  lockText,
  MAX_FILES,
  makeKeys,
  protectKeyFile,
  readKeyFile,
  unlockFile,
  unlockMessage,
} from './core.js';
import { packFiles } from './zip.js';

const $ = (id) => document.getElementById(id);
const short = (p) => `${p.slice(0, 12)}…${p.slice(-6)}`;
const MAX_FILE = 1024 * 1024 * 1024; // 1 GiB: files are processed in memory in this proof of concept

// Status lines: kind 'ok' (green), 'bad' (red) or '' (plain).
function say(el, text, kind = '') {
  el.textContent = text;
  el.className = `status ${kind}`.trim();
}

function explain(err) {
  if (err instanceof FriendlyError) return err.message;
  console.error(err);
  return 'Something went wrong. Please try again.';
}

async function busy(button, statusEl, workingText, fn) {
  if (button.disabled) return; // already working (e.g. Enter pressed twice)
  button.disabled = true;
  say(statusEl, workingText);
  try {
    // Let the browser show the status first: some steps (checking a
    // passphrase) keep the page busy for a few seconds.
    await new Promise((r) => requestAnimationFrame(() => setTimeout(r, 0)));
    await fn();
  } catch (err) {
    say(statusEl, explain(err), 'bad');
  } finally {
    button.disabled = false;
  }
}

function download(name, data, type = 'application/octet-stream') {
  const url = URL.createObjectURL(new Blob([data], { type }));
  const a = document.createElement('a');
  a.href = url;
  a.download = name;
  document.body.append(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 60_000);
}

// Save the results. A few files are saved one by one, a moment apart (browsers
// may drop downloads fired all at once). More than that are saved together in
// one ordinary .zip file, which browsers never block and which opens anywhere.
const MAX_SEPARATE_DOWNLOADS = 5;
async function downloadAll(outputs, zipName) {
  if (outputs.length > MAX_SEPARATE_DOWNLOADS) {
    download(zipName, packFiles(outputs), 'application/zip');
    return [zipName];
  }
  for (const [i, o] of outputs.entries()) {
    if (i > 0) await new Promise((r) => setTimeout(r, 250));
    download(o.name, o.bytes);
  }
  return outputs.map((o) => o.name);
}

async function copy(text, button) {
  let ok = true;
  try {
    await navigator.clipboard.writeText(text);
  } catch {
    const t = document.createElement('textarea');
    t.value = text;
    document.body.append(t);
    t.select();
    try {
      ok = document.execCommand('copy');
    } catch {
      ok = false;
    }
    t.remove();
  }
  const label = button.dataset.label ?? (button.dataset.label = button.textContent);
  button.textContent = ok ? '✓ Copied' : "Couldn't copy: please select the text and copy it yourself";
  clearTimeout(Number(button.dataset.timer));
  button.dataset.timer = String(setTimeout(() => (button.textContent = label), ok ? 2000 : 5000));
}

const readBytes = async (file) => new Uint8Array(await file.arrayBuffer());

function checkSize(file) {
  if (file.size > MAX_FILE) {
    throw new FriendlyError(`"${file.name}" is too big for this page (the limit is 1 GB for now).`);
  }
}

// ---------------------------------------------------------------- tabs
const tabs = ['keys', 'lock', 'unlock'];
function showTab(name) {
  for (const t of tabs) {
    $(`tab-${t}`).setAttribute('aria-selected', String(t === name));
    $(`tab-${t}`).tabIndex = t === name ? 0 : -1;
    $(`panel-${t}`).hidden = t !== name;
  }
}
for (const t of tabs) $(`tab-${t}`).addEventListener('click', () => showTab(t));
// Keyboard: Left/Right/Home/End move between tabs (the usual tab-list behaviour).
$('tab-keys').closest('[role="tablist"]').addEventListener('keydown', (e) => {
  const i = tabs.findIndex((t) => $(`tab-${t}`) === document.activeElement);
  if (i < 0) return;
  const next = { ArrowRight: i + 1, ArrowLeft: i - 1, Home: 0, End: tabs.length - 1 }[e.key];
  if (next === undefined) return;
  e.preventDefault();
  const t = tabs[(next + tabs.length) % tabs.length];
  showTab(t);
  $(`tab-${t}`).focus();
});
showTab('keys');

function radioToggle(name, filesBox, messageBox) {
  for (const r of document.querySelectorAll(`input[name="${name}"]`)) {
    r.addEventListener('change', () => {
      const files = document.querySelector(`input[name="${name}"]:checked`).value === 'files';
      $(filesBox).hidden = !files;
      $(messageBox).hidden = files;
    });
  }
}
radioToggle('lock-what', 'lock-files-box', 'lock-message-box');
radioToggle('unlock-what', 'unlock-files-box', 'unlock-message-box');

// Don't leave an earlier result on screen once the input it came from changes.
function clearLockResult() {
  $('lock-output').hidden = true;
  $('locked-message').value = '';
  say($('lock-status'), '');
}
function clearUnlockResult() {
  $('unlock-output').hidden = true;
  $('unlocked-message').value = '';
  say($('unlock-status'), '');
}
for (const r of document.querySelectorAll('input[name="lock-what"]')) r.addEventListener('change', clearLockResult);
for (const r of document.querySelectorAll('input[name="unlock-what"]')) r.addEventListener('change', clearUnlockResult);
for (const id of ['padlocks', 'lock-message']) $(id).addEventListener('input', clearLockResult);
$('lock-files').addEventListener('change', clearLockResult);
$('unlock-files').addEventListener('change', clearUnlockResult);
$('unlock-message').addEventListener('input', clearUnlockResult);

function listFiles(input, statusEl) {
  input.addEventListener('change', () => {
    const names = [...input.files].map((f) => f.name);
    say($(statusEl), names.length ? `Chosen: ${names.join(', ')}` : '');
  });
}
listFiles($('lock-files'), 'lock-files-list');
listFiles($('unlock-files'), 'unlock-files-list');

// ---------------------------------------------------------------- keys
let myKeys = null;
let keySaved = true;

window.addEventListener('beforeunload', (e) => {
  if (!keySaved) e.preventDefault();
});

let shown = null; // the padlock(s) currently displayed: { padlocks, codes }

async function showPadlocks(padlocks, { canSaveKey }) {
  const codes = await Promise.all(padlocks.map(checkCode));
  shown = { padlocks, codes };
  $('my-padlock').textContent = padlocks.join('\n');
  $('my-check-code').textContent = codes.join(', ');
  $('key-save-card').hidden = !canSaveKey;
  $('keys-result').hidden = false;
}

$('make-keys').addEventListener('click', async () => {
  if (myKeys && !keySaved) {
    if (!confirm("You haven't saved your current key yet. If you make a new one, the current one is lost. Make a new one anyway?")) return;
  } else if (shown) {
    if (!confirm("You already have a padlock. A new padlock comes with a new key, and padlocks you've already shared won't work with the new key. Make a new one anyway?")) return;
  }
  const btn = $('make-keys');
  btn.disabled = true;
  try {
    resetExistingKey(); // a half-opened key file would otherwise replace the new key later
    const keys = await makeKeys();
    await showPadlocks([keys.recipient], { canSaveKey: true });
    myKeys = keys;
    keySaved = false;
    clearNewPassphrase();
    say(saveKeyStatus, '');
    say($('existing-status'), '');
    say($('make-status'), '');
  } catch (err) {
    say($('make-status'), explain(err), 'bad');
  } finally {
    btn.disabled = false;
  }
});

// "Already have a key file?": show the padlock again, and get the key ready for unlocking.
let existingKeyBytes = null;

function resetExistingKey() {
  existingKeyBytes = null;
  $('existing-pass-box').hidden = true;
  $('existing-pass').value = '';
}

async function useExistingKey(key) {
  if (myKeys && !keySaved && !confirm("You haven't saved the key you just made. Use this key file instead anyway?")) {
    resetExistingKey();
    say($('existing-status'), '');
    return;
  }
  myKeys = null;
  keySaved = true;
  resetExistingKey();
  await showPadlocks(key.recipients, { canSaveKey: false });
  await keyReady(key);
  if (!key.recipients.every(isPostQuantum)) {
    say(
      $('existing-status'),
      "⚠ This is an older kind of key that isn't protected against quantum computers. It still unlocks things on the Unlock tab, but this page won't lock anything with its padlock. Consider making a new padlock and key.",
      'bad',
    );
    return;
  }
  say($('existing-status'), '✓ This is your padlock. Your key is also ready on the Unlock tab.', 'ok');
}

$('existing-key-file').addEventListener('change', async (e) => {
  const f = e.target.files[0];
  e.target.value = '';
  if (!f) return;
  resetExistingKey();
  if (myKeys && !keySaved && !confirm("You haven't saved the key you just made. Open a different key file anyway?")) return;
  if (f.size > 1_000_000) return say($('existing-status'), 'That file is too big to be a key file.', 'bad');
  const bytes = await readBytes(f);
  if (keyFileIsProtected(bytes)) {
    existingKeyBytes = bytes;
    $('existing-pass-box').hidden = false;
    say($('existing-status'), '');
    $('existing-pass').focus();
    return;
  }
  try {
    await useExistingKey(await readKeyFile(bytes));
  } catch (err) {
    say($('existing-status'), explain(err), 'bad');
  }
});

const showExisting = () =>
  busy($('existing-pass-ok'), $('existing-status'), 'Checking passphrase…', async () => {
    if (!existingKeyBytes) throw new FriendlyError('Please open your key file again.');
    await useExistingKey(await readKeyFile(existingKeyBytes, $('existing-pass').value));
  });
$('existing-pass-ok').addEventListener('click', showExisting);
$('existing-pass').addEventListener('keydown', (e) => e.key === 'Enter' && showExisting());

$('copy-padlock').addEventListener('click', (e) => copy(shown.padlocks.join('\n'), e.currentTarget));
$('save-padlock').addEventListener('click', () =>
  download(
    'my-padlock.txt',
    `# This is a Wardlock padlock (an age post-quantum public key).\n# Anyone can use it to lock files for me. It cannot unlock anything.\n# Check code: ${shown.codes.join(', ')} (call me to compare it)\n${shown.padlocks.join('\n')}\n`,
    'text/plain',
  ),
);

function hideSuggested() {
  $('suggested').textContent = '';
  $('suggested-box').hidden = true;
}

$('use-passphrase').addEventListener('change', (e) => {
  $('passphrase-fields').hidden = !e.target.checked;
  $('no-pass-warning').hidden = e.target.checked;
  if (!e.target.checked) clearNewPassphrase();
});

function clearNewPassphrase() {
  $('new-pass').value = '';
  $('new-pass2').value = '';
  hideSuggested();
}

$('suggest-pass').addEventListener('click', () => {
  const p = suggestPassphrase();
  $('new-pass').value = p;
  $('new-pass2').value = p;
  $('suggested').textContent = `Your passphrase: ${p}. Write it down and keep it somewhere safe, away from your key file.`;
  $('suggested-box').hidden = false;
});
// Typing your own passphrase replaces the suggestion, so stop showing it.
for (const id of ['new-pass', 'new-pass2']) $(id).addEventListener('input', hideSuggested);
$('hide-suggested').addEventListener('click', hideSuggested);

const saveKeyStatus = document.createElement('p');
saveKeyStatus.setAttribute('aria-live', 'polite');
$('save-key').after(saveKeyStatus);

$('save-key').addEventListener('click', () => {
  // The key being saved is the one on screen now, even if another is made meanwhile.
  const saving = myKeys;
  if (!saving) return;
  return busy($('save-key'), saveKeyStatus, 'Preparing your key file…', async () => {
    const text = keyFileText(saving);
    if ($('use-passphrase').checked) {
      const p1 = $('new-pass').value;
      checkNewPassphrase(p1, $('new-pass2').value);
      download('my-secret-key.age', await protectKeyFile(text, p1), 'text/plain');
      // Don't leave the passphrase sitting in the fields. A suggested
      // passphrase stays visible until you hide it: losing it would lock you
      // out of the key file you just saved.
      $('new-pass').value = '';
      $('new-pass2').value = '';
    } else {
      if (!confirm('Save your key file without a passphrase? Anyone who gets a copy of it could open everything locked for you.')) {
        say(saveKeyStatus, '');
        return;
      }
      download('my-secret-key.txt', text, 'text/plain');
    }
    if (myKeys !== saving) return; // a new key was made meanwhile: that one still needs saving
    keySaved = true;
    say(saveKeyStatus, '✓ Key file saved to your Downloads. Keep it safe, and make a backup copy.', 'ok');
  });
});

// ---------------------------------------------------------------- lock
const currentPadlocks = () => findPadlocks($('padlocks').value);

let describeRun = 0;
async function describePadlocks() {
  const run = ++describeRun;
  $('padlock-check').hidden = true;
  $('multi-box').hidden = true;
  $('confirm-multi').checked = false; // any change to the padlocks needs a fresh confirmation
  if (!$('padlocks').value.trim()) return say($('padlock-status'), '');
  try {
    const p = currentPadlocks();
    const pq = p.every((x) => x.startsWith('age1pq1'));
    say(
      $('padlock-status'),
      pq ? `✓ ${p.length === 1 ? 'Padlock' : `${p.length} padlocks`} found.` : '⚠ This padlock is an older kind that is not quantum-safe.',
      pq ? 'ok' : 'bad',
    );
    if (!pq) return;
    const codes = await Promise.all(p.map(checkCode));
    if (run !== describeRun) return; // the text changed while we were working
    const list = $('padlock-check-list');
    list.replaceChildren(
      ...p.map((padlock, i) => {
        const li = document.createElement('li');
        const code = document.createElement('strong');
        code.className = 'code';
        code.textContent = codes[i];
        li.append(p.length > 1 ? `Padlock ${short(padlock)}: ` : 'Check code: ', code);
        return li;
      }),
    );
    if (p.length > 1) {
      say(
        $('multi-warning'),
        `⚠ This text contains ${p.length} different padlocks, so ${p.length} different people would be able to open what you lock. If you expected only one, someone may have slipped in an extra padlock. Check every code above.`,
        'bad',
      );
      $('confirm-multi-label').textContent = `Yes, all ${p.length} of these people should be able to open it`;
      $('multi-box').hidden = false;
    }
    $('padlock-check').hidden = false;
  } catch (err) {
    say($('padlock-status'), explain(err), 'bad');
  }
}
$('padlocks').addEventListener('input', describePadlocks);

async function loadPadlockFile(f) {
  if (!f) return;
  if (f.size > 100_000) return say($('padlock-status'), 'That file is too big to be a padlock file.', 'bad');
  clearLockResult();
  $('padlocks').value = (await f.text()).trim();
  describePadlocks();
}

$('padlock-file').addEventListener('change', async (e) => {
  const f = e.target.files[0];
  e.target.value = '';
  await loadPadlockFile(f);
});

const padlockBox = $('padlocks');
padlockBox.addEventListener('dragover', (e) => {
  if (!e.dataTransfer?.types?.includes('Files')) return;
  e.preventDefault();
  e.dataTransfer.dropEffect = 'copy';
  padlockBox.classList.add('drop-active');
});
padlockBox.addEventListener('dragleave', () => padlockBox.classList.remove('drop-active'));
padlockBox.addEventListener('drop', async (e) => {
  padlockBox.classList.remove('drop-active');
  const f = e.dataTransfer?.files?.[0];
  if (!f) return;
  e.preventDefault();
  await loadPadlockFile(f);
});

$('do-lock').addEventListener('click', () =>
  busy($('do-lock'), $('lock-status'), 'Locking…', async () => {
    $('lock-output').hidden = true;
    const padlocks = currentPadlocks();
    const allowMultiple = $('confirm-multi').checked;
    const mode = document.querySelector('input[name="lock-what"]:checked').value;
    if (mode === 'message') {
      const msg = $('lock-message').value;
      if (!msg.trim()) throw new FriendlyError('Please type a message to lock.');
      $('locked-message').value = await lockText(msg, padlocks, { allowMultiple });
      $('lock-output').hidden = false;
      say($('lock-status'), '✓ Locked.', 'ok');
      return;
    }
    const files = [...$('lock-files').files];
    if (files.length === 0) throw new FriendlyError('Please choose at least one file to lock.');
    if (files.length > MAX_FILES) throw new FriendlyError(`Please lock at most ${MAX_FILES} files at a time.`);
    checkPadlocks(padlocks, { allowMultiple }); // before reading anything into memory
    let total = 0;
    for (const f of files) {
      checkSize(f);
      total += f.size;
    }
    if (total > MAX_FILE) throw new FriendlyError('Together these files are too big for this page (the limit is 1 GB for now).');
    const inputs = [];
    for (const f of files) inputs.push({ name: f.name, bytes: await readBytes(f) });
    const outputs = await lockFiles(inputs, padlocks, { hideNames: $('hide-names').checked, allowMultiple });
    const saved = await downloadAll(outputs, 'locked-files.zip');
    const what = files.length === 1 ? `"${files[0].name}"` : `${files.length} files`;
    say(
      $('lock-status'),
      saved.length === 1
        ? `✓ Locked ${what}. Look in your Downloads for "${saved[0]}" and send it any way you like.`
        : `✓ Locked ${what}. Look in your Downloads for the files ending in .age, and send them any way you like.`,
      'ok',
    );
  }),
);

$('copy-locked').addEventListener('click', (e) => copy($('locked-message').value, e.currentTarget));

// ---------------------------------------------------------------- unlock
let myKey = null; // { identities, recipients }
let pendingKeyBytes = null;

async function keyReady(key) {
  myKey = key;
  pendingKeyBytes = null;
  $('key-pass-box').hidden = true;
  $('key-pass').value = '';
  const codes = await Promise.all(key.recipients.map(checkCode));
  say($('key-status'), `✓ Key ready. It opens things locked with your padlock (check code ${codes.join(', ')}).`, 'ok');
}

$('key-file').addEventListener('change', async (e) => {
  const f = e.target.files[0];
  e.target.value = '';
  if (!f) return;
  clearUnlockResult();
  myKey = null;
  pendingKeyBytes = null;
  $('key-pass-box').hidden = true;
  $('key-pass').value = '';
  if (f.size > 1_000_000) return say($('key-status'), 'That file is too big to be a key file.', 'bad');
  const bytes = await readBytes(f);
  if (keyFileIsProtected(bytes)) {
    pendingKeyBytes = bytes;
    $('key-pass-box').hidden = false;
    say($('key-status'), '');
    $('key-pass').focus();
    return;
  }
  try {
    await keyReady(await readKeyFile(bytes));
  } catch (err) {
    say($('key-status'), explain(err), 'bad');
  }
});

const usePass = () =>
  busy($('key-pass-ok'), $('key-status'), 'Checking passphrase…', async () => {
    if (!pendingKeyBytes) throw new FriendlyError('Please open your key file again.');
    await keyReady(await readKeyFile(pendingKeyBytes, $('key-pass').value));
  });
$('key-pass-ok').addEventListener('click', usePass);
$('key-pass').addEventListener('keydown', (e) => e.key === 'Enter' && usePass());

$('do-unlock').addEventListener('click', () =>
  busy($('do-unlock'), $('unlock-status'), 'Unlocking…', async () => {
    $('unlock-output').hidden = true;
    if (!myKey) throw new FriendlyError('First open your key file (step 1).');
    const mode = document.querySelector('input[name="unlock-what"]:checked').value;
    if (mode === 'message') {
      const text = $('unlock-message').value;
      if (!text.trim()) throw new FriendlyError('Please paste the locked message.');
      const result = await unlockMessage(text, myKey.identities);
      if (result.text !== undefined) {
        $('unlocked-message').value = result.text;
        $('unlock-output').hidden = false;
        say($('unlock-status'), '✓ Unlocked.', 'ok');
        return;
      }
      // It held files rather than text: save them like unlocked files.
      return saveUnlocked(result.files);
    }
    const files = [...$('unlock-files').files];
    if (files.length === 0) throw new FriendlyError('Please choose at least one locked file.');
    let total = 0;
    for (const f of files) {
      checkSize(f);
      total += f.size;
    }
    if (total > MAX_FILE) throw new FriendlyError('Together these files are too big for this page (the limit is 1 GB for now).');
    // Unlock everything first, then decide what to save.
    const outputs = [];
    for (const f of files) {
      say($('unlock-status'), `Unlocking "${f.name}"…`);
      try {
        outputs.push(...(await unlockFile(await readBytes(f), f.name, myKey.identities)));
      } catch (err) {
        throw new FriendlyError(`"${f.name}": ${explain(err)}`);
      }
      if (outputs.length > MAX_FILES) throw new FriendlyError(`These hold more than ${MAX_FILES} files. Please unlock fewer at a time.`);
    }
    await saveUnlocked(outputs);
  }),
);

/** Ask about risky files, then save what's left. */
async function saveUnlocked(outputs) {
  const risky = outputs.filter((o) => isRiskyName(o.name));
  let skipped = 0;
  if (risky.length > 0) {
    const list = risky.slice(0, 10).map((o) => `  • ${o.name}`).join('\n') + (risky.length > 10 ? `\n  • …and ${risky.length - 10} more` : '');
    const ok = confirm(
      `Careful: ${risky.length === 1 ? 'this file' : 'these files'} could run a program on your computer if opened:\n\n${list}\n\nOnly save ${risky.length === 1 ? 'it' : 'them'} if you were expecting ${risky.length === 1 ? 'it' : 'them'} from someone you trust. Save anyway?`,
    );
    if (!ok) {
      skipped = risky.length;
      outputs = outputs.filter((o) => !risky.includes(o));
    }
  }

  const skippedNote = skipped ? ` Skipped ${skipped} risky file${skipped === 1 ? '' : 's'}.` : '';
  if (outputs.length === 0) {
    say($('unlock-status'), `Unlocked, but nothing was saved.${skippedNote}`);
    return;
  }
  const saved = await downloadAll(outputs, 'unlocked-files.zip');
  const where =
    saved.length < outputs.length
      ? `${outputs.length} files, saved together in "${saved[0]}"`
      : outputs.map((o) => `"${o.name}"`).join(', ');
  say($('unlock-status'), `✓ Unlocked ${where}. Look in your Downloads.${skippedNote}`, 'ok');
}
