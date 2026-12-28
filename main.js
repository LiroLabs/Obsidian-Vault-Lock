'use strict';
/*
 * Vault Lock — Obsidian plugin (desktop and iOS/Android)
 *
 *  - Encrypts the vault's files on this device (the whole vault or just the
 *    folders listed in "Folders encrypted locally") with AES-256-GCM.
 *  - Private folders: folders (inside the ones encrypted locally) that stay
 *    encrypted when the vault opens. They use a second key from the same password
 *    (other Argon2id associated data) that is never remembered, and only the 🔒
 *    button opens them.
 *  - Key derived with Argon2id (64 MiB, 3 passes), file format v2. The v1 format of
 *    versions before 1.11 (PBKDF2) is no longer read: such files are left alone.
 *  - An encrypted note is never editable in Obsidian (it is shown as a locked
 *    card), a damaged one is never uploaded to GitHub, and it is restored from the
 *    local backup or from the last good copy on GitHub (current or older version).
 *  - Local backup: the hidden folder .vaultlock-backup keeps the latest encrypted
 *    copy of each note that is encrypted on this device (same key; never
 *    decrypted, synced or shown by Obsidian).
 *  - Asks for the password when opening (unless it is remembered on this device).
 *  - Quick access (2.1.2): when opening, "Quick access" (sync later) or "Sync and access".
 *  - Re-encrypts when Obsidian is closed (desktop) or after X minutes of inactivity.
 *  - Syncs with GitHub in both directions, always encrypted: when opening, after X
 *    minutes of inactivity (its own timer), when closing and with the 🔄 button.
 *    Syncs that would find nothing to upload are skipped.
 *  - Devices connected to GitHub: an encrypted table in the repository says which
 *    folders go to each device ("Not on this device", "Only on this device"); new
 *    folders wait for your answer before being uploaded.
 *
 *  Encryption is deterministic per file (IV = HMAC(path + content)), so an
 *  unchanged file always produces exactly the same ciphertext and is never
 *  uploaded again. The header (KDF parameters and salt) is authenticated as GCM
 *  additional data, and every file that arrives from GitHub is also checked
 *  against its path (the IV must match).
 *
 *  GitHub (2.0, repository format 3): every file is stored as f/<name>, where
 *  <name> is an HMAC of its path, padded to a few sizes (Padmé), so GitHub sees
 *  neither folder nor note names. The paths, the real dates and the repository
 *  settings are in the file list (.vaultlock-manifest), encrypted and
 *  authenticated, which pins the exact copy of every file and has a version
 *  number that only goes up: a file taken back to an older version, deleted or
 *  added on GitHub, or the whole repository taken back, is detected.
 *  The format is described in SPEC.md.
 */

const obsidian = require('obsidian');
const { Plugin, PluginSettingTab, Setting, Notice, Modal, TFile, requestUrl, Platform } = obsidian;

// 2.1.4: whether this Obsidian is at least version v (e.g. '1.11.7'); unknown = no.
function obsidianAtLeast(v) {
  const have = String(obsidian.apiVersion || '').split('.').map((x) => parseInt(x, 10) || 0);
  if (!obsidian.apiVersion) return false;
  const want = v.split('.').map((x) => parseInt(x, 10) || 0);
  for (let i = 0; i < Math.max(have.length, want.length); i++) {
    if ((have[i] || 0) !== (want[i] || 0)) return (have[i] || 0) > (want[i] || 0);
  }
  return true;
}

// 🔒 button icon: closed = encrypted on this device, open = decrypted (icon names vary between versions).
function setLockIcon(el, closed) {
  const set = obsidian.setIcon;
  if (typeof set !== 'function') return;
  const ids = closed ? ['lock'] : ['lock-open', 'unlock', 'lock-keyhole-open'];
  for (const id of ids) {
    if (typeof obsidian.getIcon === 'function' && !obsidian.getIcon(id)) continue;
    set(el, id);
    return;
  }
  set(el, ids[0]);
}

// Node modules: only available on desktop
let nodeCrypto = null;
let fs = null;
let nodePath = null;
if (Platform && Platform.isDesktopApp) {
  try {
    nodeCrypto = require('crypto');
    fs = require('fs');
    nodePath = require('path');
  } catch (_) { /* not available */ }
}

const subtle = globalThis.crypto.subtle;

// ---------------------------------------------------------------------------
// Constants
// ---------------------------------------------------------------------------
const MAGIC = '%%VAULT-LOCK v1%%\n';  // format before 1.11 (PBKDF2): recognized, never decrypted
const MAGIC2 = '%%VAULT-LOCK v2%%\n'; // current format: Argon2id key, IV checked against the path
const V2_HDR_LEN = 24; // format version, KDF id, m (KiB), t, p, salt (16)
const KDF_ARGON2ID = 2;
const KDF_ARGON2ID_PRIVATE = 3; // private folders: same password and salt, other Argon2id associated data
const PRIVATE_AD = 'vault-lock:private-folders';
const PRIVATE_VERIFIER_PATH = '__private_verifier__';
const ARGON2_DEFAULT = { m: 65536, t: 3, p: 1 }; // 64 MiB, 3 passes (RFC 9106, second recommended option)
const ARGON2_LIMITS = { mMin: 8, mMax: 262144, tMax: 6, pMax: 8 }; // accepted when reading a file (2.1.5: at most 256 MiB and 6 passes; before, 1 GiB and 10)
const MAX_EXTRA_KEYS = 4; // other keys (older passwords) derived at most while decrypting
const OTHER_KEY = 'encrypted with another key (password changed on another device? use "Reconnect to GitHub")';
const TMP_EXT = '.vaultlock-tmp';
const SETTINGS_BACKUP_FILE = 'data.backup.json'; // 2.1.1: spare copy of data.json
const SETTINGS_BACKUP_EVERY = 5 * 60 * 1000;
const GATE_MOBILE = 6 * 1024 * 1024; // 2.1.15: bytes of files handled at the same time in a sync
const GATE_DESKTOP = 96 * 1024 * 1024;
const SYNC_MARK = 'vault-lock-sync-mark'; // 2.1.15: how far the running sync has got (in Obsidian's storage for this vault)
const CHECKPOINT_MS = 15000; // 2.1.15: what a sync has compared is saved this often
const VERIFIER_TEXT = 'VAULT-LOCK-OK';
const INIT_FILE = '.vault-lock-init';
const OLD_TFA_FILE = '.vaultlock-2fa'; // 2FA settings of versions before 2.0 (2FA was removed): deleted
const CFG_FILE = '.vaultlock-config';  // encrypted copy of the GitHub settings (and token)
const SPECIAL = new Set([CFG_FILE]); // internal files: always encrypted, synced
const IDX_FILE = '.vaultlock-mtimes'; // 1.x repositories: encrypted index with each file's real dates (read when moving)
const REPO_FILE = '.vaultlock-repo'; // 1.x repositories: the repository settings (read when moving)
const MANIFEST_FILE = '.vaultlock-manifest'; // 2.0: encrypted file list (paths, dates, repository settings)
const BLOB_DIR = 'f'; // 2.0: every file is stored on GitHub as f/<opaque name>
const NAME_RE = /^f\/[0-9a-f]{40}$/;
const REPO_FORMAT = 3; // format of the GitHub repository (Vault Lock 2.0)
// 2.1: a copy of Obsidian's settings (the config folder, .obsidian) in the folder settings/ of the
// repository, encrypted like the notes, uploaded and applied only when you ask (SPEC.md, section 8).
const SETTINGS_DIR = 'settings';
const SETTINGS_INDEX = SETTINGS_DIR + '/index'; // its encrypted file list
const SETTINGS_NAME_RE = /^settings\/[0-9a-f]{40}$/;
const SETTINGS_TAG = '/settings/'; // + path inside the config folder: the path a settings file is encrypted and named with
const SETTINGS_INDEX_TAG = '/settings'; // the path of its file list (vault paths never start with '/', so they never meet)
const SETTINGS_FORMAT = 1;
const SETTINGS_MAX_FILE = 50 * 1024 * 1024; // larger files of the config folder are not copied
// 2.1.1: caches that plugins keep in their folder (Text Extractor keeps one small file per image) are not
// settings: they are never copied. A plugin folder with more files than this is copied without its subfolders,
// and an upload with more files than SETTINGS_MAX_FILES is refused.
const SETTINGS_CACHE_DIRS = new Set(['cache', '.cache', 'caches', 'tmp', 'temp', 'logs']);
const SETTINGS_MAX_PLUGIN_FILES = 400;
const SETTINGS_MAX_FILES = 3000;
const SETTINGS_KINDS = ['options', 'plugins', 'appearance', 'layout'];
const SETTINGS_JUNK = new Set(['.ds_store', 'thumbs.db', 'desktop.ini']);
const SETTINGS_MERGED = new Set(['community-plugins.json', 'appearance.json', 'app.json']); // merged with this device's own when applied
const BACKUP_DIR = '.vaultlock-backup'; // this device only: latest encrypted copy of each note encrypted here
// Startup cover: CSS snippet that Obsidian loads BEFORE plugins. It hides the window
// until the plugin shows its screen (password), so the last note is never visible.
const COVER_SNIPPET = 'vault-lock-cover';
const FILE_VIEWS = new Set(['markdown', 'canvas', 'pdf', 'image', 'audio', 'video', 'excalidraw', 'bases']);
const COVER_READY = 'vault-lock-ready';
const COVER_CSS = `/* Vault Lock: hides Obsidian at startup until the password screen appears.
   Created and removed by the Vault Lock plugin itself; no need to touch it.
   If the plugin never loads, the window is shown anyway after 20 seconds. */
body:not(.${COVER_READY}):not(.is-popout-window) {
  background-color: var(--background-primary);
}
body:not(.${COVER_READY}):not(.is-popout-window) .app-container,
body:not(.${COVER_READY}):not(.is-popout-window) .titlebar-text {
  visibility: hidden;
  opacity: 0;
  animation: vault-lock-reveal 0s linear 20s forwards;
}
@keyframes vault-lock-reveal {
  to { visibility: visible; opacity: 1; }
}
`;
const KEY_STORE = 'vault-lock-remembered-key'; // key remembered on this device (outside the vault)
const IDB_NAME = 'vault-lock-crypt-keys'; // mobile: IndexedDB database with the key that wraps the remembered key
const WRAP_AD = 'vault-lock remembered key';
const TRASH_DIR = '.trash'; // Obsidian's trash folder: never synced, never decrypted
const inTrash = (rel) => rel === TRASH_DIR || rel.startsWith(TRASH_DIR + '/');
const IDX_HLEN = 10;    // sha characters stored in the index (which content each date belongs to)
const MTIME_TOL = 2000; // tolerance (ms) when comparing dates across file systems
const CONFLICT_RE = /^(.*) \((?:conflicto|conflict) \d{4}-\d{2}-\d{2} \d{4}\)(\.[^./]+)?$/;

// 2.1.6: front matter fields that never cause a conflict. Linter and similar plugins rewrite them on each device
// (the date of the last change, a hash of the text), so two devices can end up with the same note that differs
// only there.
const CONFLICT_FREE_DEFAULT = 'updated, hash, modified, date modified';
function conflictFreeSet(text) {
  return new Set(String(text || '').split(',').map((f) => f.trim().replace(/^["']|["']$/g, '').trim().toLowerCase()).filter(Boolean));
}
// A top-level "key:" line of a front matter, and where the front matter ends (the line of the closing ---, or -1).
const FM_KEY_RE = /^(?:"([^"]*)"|'([^']*)'|([^\s:#'"\-][^:]*?))[ \t]*:(?:[ \t]|$)/;
function fmKey(line) {
  const m = FM_KEY_RE.exec(line.replace(/\r$/, ''));
  return m ? (m[1] !== undefined ? m[1] : m[2] !== undefined ? m[2] : m[3]).trim().toLowerCase() : null;
}
function fmEnd(lines) {
  if (!lines.length || lines[0].replace(/\r$/, '') !== '---') return -1;
  for (let i = 1; i < lines.length; i++) if (lines[i].replace(/\r$/, '') === '---') return i;
  return -1;
}
function utf8Text(bytes) {
  try { return new TextDecoder('utf-8', { fatal: true }).decode(bytes); } catch (_) { return null; }
}
// The text of a note without those fields in its front matter; null if it is not UTF-8 text or has no front matter.
function withoutFields(bytes, fields) {
  const t = utf8Text(bytes);
  if (t === null) return null;
  const lines = t.split('\n');
  const end = fmEnd(lines);
  if (end < 0) return null;
  const out = [lines[0]];
  let skip = false;
  for (let i = 1; i < end; i++) {
    const ln = lines[i].replace(/\r$/, '');
    if (skip && (/^[ \t]/.test(ln) || /^-(\s|$)/.test(ln))) continue; // the value of a removed field goes on
    const key = fmKey(ln);
    skip = !!key && fields.has(key);
    if (!skip) out.push(lines[i]);
  }
  return out.concat(lines.slice(end)).join('\n');
}

// 2.1.6: "Automatically merge". Three-way merge of a Markdown note, line by line, against the last version that
// both devices had (the base): what each device changed in a different place is combined. If both changed the
// same lines, or lines next to each other, there is no merge (null) and the note gets its conflict copy, as with
// "Create conflict file". In the front matter, a clash only between fields that never cause a conflict
// ("updated", "hash"…) takes GitHub's lines.
const MERGE_MAX_BYTES = 2 * 1024 * 1024;
const MERGE_MAX_EDITS = 1000; // lines added or removed on one side; with more, no merge
// For each line of a, the line of b it pairs with in a longest common subsequence (-1: none); null if the copies
// differ in more than MERGE_MAX_EDITS lines. Myers' diff, after removing the common start and end.
function lcsMatch(a, b) {
  const out = new Int32Array(a.length).fill(-1);
  let s = 0;
  while (s < a.length && s < b.length && a[s] === b[s]) { out[s] = s; s++; }
  let ea = a.length;
  let eb = b.length;
  while (ea > s && eb > s && a[ea - 1] === b[eb - 1]) { ea--; eb--; out[ea] = eb; }
  const n = ea - s;
  const m = eb - s;
  if (!n || !m) return out;
  const dmax = Math.min(n + m, MERGE_MAX_EDITS);
  const off = dmax + 1;
  const v = new Int32Array(2 * dmax + 3);
  const trace = []; // v before each round d, for k = -d-1 … d+1
  let found = -1;
  for (let d = 0; d <= dmax && found < 0; d++) {
    trace.push(v.slice(off - d - 1, off + d + 2));
    for (let k = -d; k <= d; k += 2) {
      let x = k === -d || (k !== d && v[off + k - 1] < v[off + k + 1]) ? v[off + k + 1] : v[off + k - 1] + 1;
      let y = x - k;
      while (x < n && y < m && a[s + x] === b[s + y]) { x++; y++; }
      v[off + k] = x;
      if (x >= n && y >= m) { found = d; break; }
    }
  }
  if (found < 0) return null;
  let x = n;
  let y = m;
  for (let d = found; d >= 0; d--) {
    let px = 0;
    let py = 0;
    if (d > 0) {
      const t = trace[d];
      const k = x - y;
      const pk = k === -d || (k !== d && t[k + d] < t[k + d + 2]) ? k + 1 : k - 1;
      px = t[pk + d + 1];
      py = px - pk;
    }
    while (x > px && y > py) { x--; y--; out[s + x] = s + y; }
    x = px;
    y = py;
  }
  return out;
}
function merge3(baseT, localT, remoteT, free) {
  const B = baseT.split('\n');
  const Lo = localT.split('\n');
  const R = remoteT.split('\n');
  const mL = lcsMatch(B, Lo);
  const mR = lcsMatch(B, R);
  if (!mL || !mR) return null;
  const fB = fmEnd(B);
  const fL = fmEnd(Lo);
  const fR = fmEnd(R);
  const same = (x, y) => x.length === y.length && x.every((v, t) => v === y[t]);
  const inFm = (from, to, f) => f > 0 && from >= 1 && to <= f;
  const freeLine = (ln) => { const key = fmKey(ln); return !!key && !!free && free.has(key); };
  const out = [];
  let i = 0;
  let j = 0;
  let k = 0;
  for (;;) {
    let i2 = i;
    while (i2 < B.length && (mL[i2] < 0 || mR[i2] < 0)) i2++; // next line of the base that both devices kept
    const j2 = i2 < B.length ? mL[i2] : Lo.length;
    const k2 = i2 < B.length ? mR[i2] : R.length;
    if (i2 > i || j2 > j || k2 > k) {
      const b = B.slice(i, i2);
      const l = Lo.slice(j, j2);
      const r = R.slice(k, k2);
      if (same(l, b)) out.push(...r); // changed only on GitHub
      else if (same(r, b) || same(l, r)) out.push(...l); // changed only here, or the same change on both
      else if (inFm(i, i2, fB) && inFm(j, j2, fL) && inFm(k, k2, fR) && [...b, ...l, ...r].every(freeLine)) out.push(...r);
      else return null; // both changed the same place
    }
    if (i2 >= B.length) break;
    out.push(B[i2]);
    i = i2 + 1;
    j = j2 + 1;
    k = k2 + 1;
  }
  return out.join('\n');
}
// The merged note (bytes), or null when it cannot be merged.
function mergeNote(base, local, remote, free) {
  if (!base || !local || !remote || Math.max(base.length, local.length, remote.length) > MERGE_MAX_BYTES) return null;
  const bt = utf8Text(base);
  const lt = utf8Text(local);
  const rt = utf8Text(remote);
  if (bt === null || lt === null || rt === null) return null;
  const m = merge3(bt, lt, rt, free);
  return m === null ? null : utf8(m);
}
// Two copies of a Markdown note that differ only in those fields.
function onlyFieldsDiffer(rel, a, b, fields) {
  if (!fields || !fields.size || !/\.md$/i.test(rel) || !a || !b) return false;
  const x = withoutFields(a, fields);
  return x !== null && x === withoutFields(b, fields);
}
const INLINE_MAX = 1024 * 1024;
// 2.1.16: larger files are left out of the sync (setting maxUploadMB). GitHub refuses very large uploads (422
// "input was too large"), and a file takes about 1.8 times its size in the request: encrypted text, encoded again.
const MAX_UPLOAD_MB = 25;
const tooLargeForGitHub = (e) => !!e && (e.status === 413 || (e.status === 422 && /too large/i.test(e.message || '')));
const BATCH_BYTES = 4 * 1024 * 1024;
const BATCH_ENTRIES = 300;
const MIN_PW = 14; // or a passphrase of 4+ words with at least MIN_PHRASE characters
const MIN_PHRASE = 16;
const IO_PARALLEL = 8; // files encrypted/decrypted at the same time
const QUICK_SYNC_QUIET = 20000; // quick access: the delayed sync waits for 20 s without touching anything
const SYNC_IDLE_MIN = 10; // "Sync after X minutes of inactivity": minimum (fewer commits on GitHub)
const SELF_WRITE_MS = 3000; // a change Obsidian reports this soon after the plugin wrote the file is the plugin's own
const CLOSE_ASK_S = 15; // close window: seconds before "Save and close" applies by itself
const CLOSE_SETTLE_MS = 1500; // the window closes at least this long after the plugin's work on close began
const DEVICE_FIELDS = ['name', 'notOn', 'notOnDone', 'onlyOn', 'removed', 'reads']; // device table: each with its own time (field + 'T')
// reads (2.1.5): the newest file list format that device reads (0 = before 2.1.5: format 3). See listZipOk.
const DEVICE_NAME_MAX = 40;
const RULE_SYNC_DELAY = 4000; // after changing folder rules in the settings, sync this much later
const QUESTIONS_DELAY = 1500; // after the vault opens, the waiting questions appear this much later
const RECENT_FIRST = 50; // 2.1.8: most recently modified notes decrypted first when opening (remembered when encrypting)
const LOAD_BANNER_MIN = 200; // decrypted files from which the "loading your notes" banner is shown
const LOAD_QUIET_FIRST_MS = 20000; // banner: Obsidian has not reported any file yet after this long → it stops waiting
const LOAD_QUIET_MS = 6000; // banner: no file reported for this long → it stops waiting
const LOAD_MAX_MS = 10 * 60000; // banner: never shown longer than this
const DEVICE_STORE = 'vault-lock-crypt-device'; // this device's id, also kept in Obsidian's storage for the vault

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
// Is this path in the list (same text, ignoring capitals)?
const listHas = (list, p) => (list || []).some((x) => x.toLowerCase() === String(p).toLowerCase());
const listWithout = (list, p) => (list || []).filter((x) => x.toLowerCase() !== String(p).toLowerCase());
const pad2 = (n) => String(n).padStart(2, '0');

// ---------------------------------------------------------------------------
// Bytes
// ---------------------------------------------------------------------------
const te = new TextEncoder();
const td = new TextDecoder();
const utf8 = (s) => te.encode(s);
const fromUtf8 = (b) => td.decode(b);
const MAGIC_BYTES = utf8(MAGIC);
const MAGIC2_BYTES = utf8(MAGIC2);

function concat(...arrs) {
  let n = 0;
  for (const a of arrs) n += a.length;
  const out = new Uint8Array(n);
  let o = 0;
  for (const a of arrs) { out.set(a, o); o += a.length; }
  return out;
}

function bytesEqual(a, b) {
  if (a.length !== b.length) return false;
  for (let i = 0; i < a.length; i++) if (a[i] !== b[i]) return false;
  return true;
}

function toAB(u8) {
  return u8.buffer.slice(u8.byteOffset, u8.byteOffset + u8.byteLength);
}

function toB64(u8) {
  return obsidian.arrayBufferToBase64(toAB(u8));
}

function fromB64(s) {
  return new Uint8Array(obsidian.base64ToArrayBuffer(s.replace(/\s+/g, '')));
}

function hex(u8) {
  let s = '';
  for (const b of u8) s += b.toString(16).padStart(2, '0');
  return s;
}

function randomBytes(n) {
  return globalThis.crypto.getRandomValues(new Uint8Array(n));
}

function wrap76(s) {
  const out = [];
  for (let i = 0; i < s.length; i += 76) out.push(s.slice(i, i + 76));
  return out.join('\n');
}

// Password rules (new passwords only): null if it is acceptable, otherwise the reason.
// Accepted: MIN_PW characters mixing at least two kinds, or a passphrase of 4+ words.
function passwordProblem(pw) {
  const s = pw || '';
  const words = s.trim().split(/[\s\-_.,;]+/).filter((w) => w.length >= 2);
  const phrase = words.length >= 4 && s.length >= MIN_PHRASE;
  if (!phrase) {
    if (s.length < MIN_PW) {
      return `The password must have at least ${MIN_PW} characters, or be a passphrase of 4 or more words (at least ${MIN_PHRASE} characters). The safest: 4–5 random words.`;
    }
    const kinds = [/[a-z]/, /[A-Z]/, /[0-9]/, /[^A-Za-z0-9]/].filter((r) => r.test(s)).length;
    if (kinds < 2) return 'Mix at least two kinds of characters (lowercase, uppercase, digits, symbols), or use a passphrase of 4 or more words.';
  }
  if (new Set(s).size < 6) return 'The password uses too few different characters.';
  if (/0123456789|1234567890|abcdefghij|qwertyuiop|asdfghjkl/i.test(s)) return 'The password is too predictable (keyboard or number sequence).';
  return null;
}

// ---------------------------------------------------------------------------
// 2.1.8: the "created" property of a note's YAML (restore dates from a copy)
// ---------------------------------------------------------------------------
const CREATED_PROP = 'created';
const CREATED_RE = /^(\d{4})-(\d{2})-(\d{2})(?:([T ])(\d{2}):(\d{2})(?::(\d{2}))?)?$/;

// The YAML at the top of a note: { start, end } of its lines (end = index of the closing ---), or null.
function frontmatterRange(text) {
  const t = text.charCodeAt(0) === 0xfeff ? text.slice(1) : text;
  const off = text.length - t.length;
  if (!/^---\r?\n/.test(t)) return null;
  const m = /\r?\n---[ \t]*(\r?\n|$)/.exec(t.slice(3));
  if (!m) return null;
  return { start: off + t.indexOf('\n') + 1, end: off + 3 + m.index };
}

// { t: ms (local time), raw, line: [from, to] of the value } of "created:" in the YAML, or null.
function yamlCreated(text) {
  const r = frontmatterRange(text);
  if (!r) return null;
  const re = new RegExp(`^${CREATED_PROP}:[ \\t]*(.*?)[ \\t]*\\r?$`, 'm');
  const body = text.slice(r.start, r.end);
  const m = re.exec(body);
  if (!m || !m[1]) return null;
  const raw = m[1];
  const t = createdValueTime(raw);
  if (t == null) return null;
  const from = r.start + m.index + m[0].indexOf(raw, CREATED_PROP.length + 1);
  return { t, raw, from, to: from + raw.length };
}

// The value without quotes or [[ ]]: { pre, inner, post }.
function createdParts(raw) {
  const m = /^(["']?(?:\[\[)?)(.*?)((?:\]\])?["']?)$/.exec(raw);
  return m ? { pre: m[1], inner: m[2], post: m[3] } : { pre: '', inner: raw, post: '' };
}

function createdValueTime(raw) {
  const m = CREATED_RE.exec(createdParts(raw).inner);
  if (!m) return null; // another format: left alone
  const d = new Date(+m[1], +m[2] - 1, +m[3], m[5] ? +m[5] : 0, m[6] ? +m[6] : 0, m[7] ? +m[7] : 0);
  const t = d.getTime();
  return t > 0 ? t : null;
}

// The date t written in the same format (and quotes) as raw.
function createdLike(raw, t) {
  const { pre, inner, post } = createdParts(raw);
  const m = CREATED_RE.exec(inner);
  if (!m) return null;
  const d = new Date(t);
  const z = (n) => String(n).padStart(2, '0');
  let v = `${d.getFullYear()}-${z(d.getMonth() + 1)}-${z(d.getDate())}`;
  if (m[4]) v += `${m[4]}${z(d.getHours())}:${z(d.getMinutes())}` + (m[7] != null ? `:${z(d.getSeconds())}` : '');
  return pre + v + post;
}

async function runPool(items, n, fn) {
  let i = 0;
  const workers = Array.from({ length: Math.min(n, items.length) }, async () => {
    while (i < items.length) {
      const it = items[i++];
      await fn(it);
    }
  });
  await Promise.all(workers);
}

// 2.1.15: limits how many bytes of files are in memory at the same time (a file larger than the limit goes alone).
// On a phone, several big attachments at once (each one several times in memory: encrypted, base64, JSON) made
// iOS close Obsidian in the middle of a sync, and it started again from the beginning.
class ByteGate {
  constructor(max) { this.max = max; this.used = 0; this.n = 0; this.queue = []; }

  async run(bytes, fn) {
    const b = Math.max(0, Number(bytes) || 0);
    if (this.queue.length || (this.n && this.used + b > this.max)) await new Promise((go) => this.queue.push({ b, go }));
    else this.take(b);
    try {
      return await fn();
    } finally {
      this.used -= b;
      this.n--;
      while (this.queue.length && (!this.n || this.used + this.queue[0].b <= this.max)) {
        const x = this.queue.shift();
        this.take(x.b);
        x.go();
      }
    }
  }

  take(b) { this.used += b; this.n++; }
}

// ---------------------------------------------------------------------------
// Cryptography (WebCrypto: works on desktop and mobile)
// ---------------------------------------------------------------------------
// Keys from the 64 bytes derived with Argon2id (also the key remembered on this device):
// bytes 0-31 = AES-256-GCM key, bytes 32-63 = HMAC-SHA256 key (IVs). hdr: the v2 header of the key.
async function keysFromRaw(raw, salt, hdr) {
  if (!hdr || raw.length !== 64) throw new Error('Unsupported key');
  const enc = await subtle.importKey('raw', raw.slice(0, 32), { name: 'AES-GCM' }, false, ['encrypt', 'decrypt']);
  const mac = await subtle.importKey('raw', raw.slice(32, 64), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
  const h = new Uint8Array(hdr);
  return { raw: new Uint8Array(raw), enc, mac, salt: new Uint8Array(salt), hdr: h, v: 2, id: keyIdFrom(salt, h) };
}

function keyIdFrom(salt, hdr) {
  return hdr ? '2:' + hex(hdr) : '1:' + hex(salt);
}

// Which key a file was encrypted with (v1: the salt; v2: salt + KDF parameters).
function keyIdOf(parsed) {
  return keyIdFrom(parsed.salt, parsed.v === 2 ? parsed.hdr : null);
}

function makeV2Header(salt, kdf) {
  const h = new Uint8Array(V2_HDR_LEN);
  const dv = new DataView(h.buffer);
  h[0] = 2;
  h[1] = KDF_ARGON2ID;
  dv.setUint32(2, kdf.m, true);
  h[6] = kdf.t;
  h[7] = kdf.p;
  h.set(salt, 8);
  return h;
}

function readV2Header(hdr) {
  const dv = new DataView(hdr.buffer, hdr.byteOffset, hdr.byteLength);
  const k = { kdf: hdr[1], m: dv.getUint32(2, true), t: hdr[6], p: hdr[7], salt: hdr.subarray(8, 24) };
  const L = ARGON2_LIMITS;
  if (hdr[0] !== 2 || (k.kdf !== KDF_ARGON2ID && k.kdf !== KDF_ARGON2ID_PRIVATE) || k.m < L.mMin || k.m > L.mMax || k.t < 1 || k.t > L.tMax || k.p < 1 || k.p > L.pMax) {
    throw new Error('Unsupported key parameters');
  }
  return k;
}

// v2: Argon2id with the parameters stored in the header.
async function deriveKeysV2(password, hdr) {
  const k = readV2Header(hdr);
  await sleep(30); // lets the waiting screen paint before the derivation
  const pwd = utf8(password);
  try {
    const ad = k.kdf === KDF_ARGON2ID_PRIVATE ? utf8(PRIVATE_AD) : undefined;
    const raw = await argon2id({ pwd, salt: k.salt, t: k.t, m: k.m, p: k.p, outLen: 64, ad });
    try { return await keysFromRaw(raw, k.salt, hdr); } finally { raw.fill(0); }
  } finally {
    pwd.fill(0);
  }
}

// A new key (new password) is always v2.
function newKeys(password) {
  return deriveKeysV2(password, makeV2Header(randomBytes(16), ARGON2_DEFAULT));
}

// The key of an encrypted file (or of the verifier). The v1 format (PBKDF2, before 1.11) is not read.
async function deriveKeysFor(password, parsed) {
  if (parsed.v !== 2) {
    throw new Error('This vault or file uses the format of Vault Lock before 1.11 (PBKDF2). Open it with Vault Lock 1.15 and use "Upgrade the encryption to Argon2id" first.');
  }
  return deriveKeysV2(password, parsed.hdr);
}

// Private folders: a second key from the same password and salt, with other Argon2id associated
// data. It is never remembered on the device, so a remembered vault key cannot open them.
function privateHeaderOf(hdr) {
  const h = new Uint8Array(hdr);
  h[1] = KDF_ARGON2ID_PRIVATE;
  return h;
}

function derivePrivateKeys(password, vaultHdr) {
  return deriveKeysV2(password, privateHeaderOf(vaultHdr));
}

function isPrivateParsed(parsed) {
  return !!(parsed && parsed.v === 2 && parsed.hdr && parsed.hdr[1] === KDF_ARGON2ID_PRIVATE);
}

// KDF id of a v2 file from its first bytes, without decoding the whole file (0 = v1 or unknown).
function headerKdf(buf) {
  if (magicVersion(buf) !== 2) return 0;
  let s = '';
  for (let i = MAGIC_BYTES.length; i < buf.length && s.length < 4; i++) {
    const c = buf[i];
    if (c !== 10 && c !== 13) s += String.fromCharCode(c);
  }
  try {
    const b = fromB64(s);
    return b.length >= 2 && b[0] === 2 ? b[1] : 0;
  } catch (_) {
    return 0;
  }
}

function wipeKeys(k) {
  if (k && k.raw) k.raw.fill(0);
}

function packEncrypted(keys, iv, tag, ct) {
  return utf8(MAGIC2 + wrap76(toB64(concat(keys.hdr, iv, tag, ct))) + '\n');
}

// Does the index date belong to this content? (l = canonical sha of the encrypted file)
function idxMatch(e, l) {
  return !!(e && e.m > 0 && (!e.h || (l && l.startsWith(e.h))));
}

async function encryptBytes(keys, relPath, plain) {
  const mac = new Uint8Array(await subtle.sign('HMAC', keys.mac, concat(utf8(relPath), new Uint8Array([0]), plain)));
  const iv = mac.slice(0, 12);
  // the header (KDF parameters and salt) is authenticated too, as GCM additional data
  const gcm = { name: 'AES-GCM', iv, additionalData: keys.hdr };
  const out = new Uint8Array(await subtle.encrypt(gcm, keys.enc, plain));
  const ct = out.subarray(0, out.length - 16);
  const tag = out.subarray(out.length - 16);
  return packEncrypted(keys, iv, tag, ct);
}

// Synchronous version (desktop only) for the emergency encryption when the window closes.
function encryptBytesSync(keys, relPath, plain) {
  const h = nodeCrypto.createHmac('sha256', keys.raw.subarray(32, 64));
  h.update(utf8(relPath));
  h.update(new Uint8Array([0]));
  h.update(plain);
  const iv = new Uint8Array(h.digest().subarray(0, 12));
  const c = nodeCrypto.createCipheriv('aes-256-gcm', keys.raw.subarray(0, 32), iv);
  c.setAAD(keys.hdr);
  const ct = concat(c.update(plain), c.final());
  return packEncrypted(keys, iv, new Uint8Array(c.getAuthTag()), ct);
}

function decryptBytesSync(keys, buf) {
  const p = parseEncrypted(buf);
  if (p.v !== 2) throw new Error('Unsupported format');
  const d = nodeCrypto.createDecipheriv('aes-256-gcm', keys.raw.subarray(0, 32), p.iv);
  d.setAAD(p.hdr);
  d.setAuthTag(p.tag);
  return concat(d.update(p.ct), d.final());
}

// Version of the encryption mark on the first line (1 or 2), or 0 if there is none.
function magicVersion(buf) {
  const n = MAGIC_BYTES.length - 1; // without the final line break (both marks have the same length)
  if (!buf || buf.length < n + 1) return 0;
  for (let i = 0; i < n; i++) {
    if (i === 14) continue; // the version digit
    if (buf[i] !== MAGIC_BYTES[i]) return 0;
  }
  if (buf[14] !== 49 && buf[14] !== 50) return 0; // '1' or '2'
  if (!(buf[n] === 10 || (buf[n] === 13 && buf[n + 1] === 10))) return 0;
  return buf[14] - 48;
}

// Is it an encrypted file? The mark AND a base64 body: a plain note that only starts with the
// mark line (for example, a note about this plugin) is treated as a normal note and encrypted.
function isEncrypted(buf) {
  if (!magicVersion(buf)) return false;
  const end = Math.min(buf.length, MAGIC_BYTES.length + 4096);
  let chars = 0;
  for (let i = MAGIC_BYTES.length; i < end; i++) {
    const c = buf[i];
    if ((c >= 65 && c <= 90) || (c >= 97 && c <= 122) || (c >= 48 && c <= 57) || c === 43 || c === 47 || c === 61) chars++;
    else if (c !== 10 && c !== 13) return false;
  }
  return chars >= 60;
}

// ---- Damaged encrypted notes ----
// AES-GCM authenticates every byte: if a single character of the encrypted text is changed, removed or
// added, the note can no longer be decrypted by anyone. Such a note is never uploaded to GitHub (that
// would spread the damage) and is restored from the last good copy there.

// Text that looks like an encrypted note (the mark and a base64 body), even if it no longer decodes:
// characters removed, or others typed in the middle. A note that only starts with the mark line and
// then has normal text (for example a note about this plugin) does not count.
function cipherLikeText(s) {
  const nl = s.indexOf('\n');
  if (nl < 0 || nl > 40 || !/VAULT-LOCK|LOCK v[12]/.test(s.slice(0, nl))) return false;
  let ok = 0;
  let bad = 0;
  let run = 0;
  let longest = 0;
  const end = Math.min(s.length, nl + 1 + 4096);
  for (let i = nl + 1; i < end; i++) {
    const c = s.charCodeAt(i);
    if ((c >= 65 && c <= 90) || (c >= 97 && c <= 122) || (c >= 48 && c <= 57) || c === 43 || c === 47 || c === 61) {
      ok++;
      if (++run > longest) longest = run;
    } else {
      run = 0;
      if (c !== 10 && c !== 13) bad++;
    }
  }
  return longest >= 40 && bad * 10 <= ok;
}

function cipherLike(buf) {
  if (!buf || buf.length < 20 || buf[0] !== 37) return false; // '%'
  return cipherLikeText(fromUtf8(buf.subarray(0, Math.min(buf.length, 4200))));
}

// Where the encrypted text starts in a note's text (after properties added by another plugin), or -1.
function cipherStartIn(text) {
  let off = 0;
  if (text.startsWith('---')) {
    const e = text.indexOf('\n---', 3);
    if (e < 0 || e > 65536) return -1;
    const nl = text.indexOf('\n', e + 4);
    if (nl < 0) return -1;
    off = nl + 1;
    while (off < text.length && /\s/.test(text[off])) off++;
  } else if (text.charCodeAt(0) !== 37) {
    return -1;
  }
  return cipherLikeText(text.slice(off, off + 4200)) ? off : -1;
}

// The encrypted text exactly as the plugin writes it: complete base64 (a multiple of 4 characters,
// padding only at the end). Removing or adding characters breaks this, so it is seen even without the key.
function strictCipherBody(buf) {
  if (!magicVersion(buf)) return false;
  const s = fromUtf8(buf.subarray(MAGIC_BYTES.length)).replace(/\s+/g, '');
  return s.length > 0 && s.length % 4 === 0 && /^[A-Za-z0-9+/]+={0,2}$/.test(s);
}

// Quick test on the bytes, without decoding: is there an encryption mark ("…LOCK…") at the start of the
// note, or right after its properties? Only the properties block is scanned, not the note.
function markNear(buf) {
  let i = 0;
  if (buf[0] === 45) { // '-': the mark would come after the closing '---'
    const lim = Math.min(buf.length, 65536) - 3;
    i = -1;
    for (let j = 3; j < lim; j++) {
      if (buf[j] === 10 && buf[j + 1] === 45 && buf[j + 2] === 45 && buf[j + 3] === 45) { i = j + 4; break; }
    }
    if (i < 0) return false;
  }
  const end = Math.min(buf.length, i + 200) - 3;
  for (let k = i; k < end; k++) {
    if (buf[k] === 76 && buf[k + 1] === 79 && buf[k + 2] === 67 && buf[k + 3] === 75) return true;
  }
  return false;
}

function damagedError(rel, why) {
  const e = new Error(`${rel}: ${why}`);
  e.damaged = true;
  return e;
}

function shortList(list, n = 5) {
  return list.slice(0, n).join(', ') + (list.length > n ? '…' : '');
}

// Another plugin (Linter, a template…) may add YAML properties on top of an encrypted note.
// If the file is "---…---" followed by an encrypted note, returns the encrypted note inside.
const INJECTED_RE = /^---\r?\n[\s\S]*?\r?\n---[ \t]*\r?\n\s*(?=%%VAULT-LOCK v[12]%%[ \t]*\r?\n)/;
const MARK_RE = /^%%VAULT-LOCK v[12]%%[ \t]+\r?\n/; // mark with spaces added at the end of the line

function fixMarker(buf) {
  const nl = buf.indexOf(10);
  if (nl < 0) return null;
  const m = /^%%VAULT-LOCK v([12])%%/.exec(fromUtf8(buf.subarray(0, Math.min(nl, 64))));
  if (!m) return null;
  const mb = m[1] === '2' ? MAGIC2_BYTES : MAGIC_BYTES;
  const out = new Uint8Array(mb.length + buf.length - nl - 1);
  out.set(mb, 0);
  out.set(buf.subarray(nl + 1), mb.length);
  return isEncrypted(out) ? out : null;
}

// Snippet operations are queued, also between the old and the new instance of the plugin.
function coverQueue(fn) {
  const g = typeof globalThis !== 'undefined' ? globalThis : window;
  const p = (g.__vaultLockCoverQ || Promise.resolve()).catch(() => {}).then(fn);
  g.__vaultLockCoverQ = p.catch((e) => console.error('[Vault Lock] startup cover', e));
  return g.__vaultLockCoverQ;
}

function looksInjected(head) {
  if (!head || head.length < 8 || (head[0] !== 45 && head[0] !== 37)) return false; // '-' or '%'
  const t = fromUtf8(head.subarray(0, Math.min(head.length, 4096)));
  return INJECTED_RE.test(t) || MARK_RE.test(t);
}

function extractInjected(buf) {
  if (!buf || buf.length < MAGIC_BYTES.length + 8 || (buf[0] !== 45 && buf[0] !== 37)) return null;
  const t = fromUtf8(buf.subarray(0, Math.min(buf.length, 65536)));
  if (MARK_RE.test(t)) return fixMarker(buf);
  const m = t.match(INJECTED_RE);
  if (!m) return null;
  const inner = buf.subarray(utf8(m[0]).length);
  if (isEncrypted(inner)) return inner;
  return MARK_RE.test(fromUtf8(inner.subarray(0, 64))) ? fixMarker(inner) : null;
}

function parseEncrypted(buf) {
  const v = magicVersion(buf);
  if (!v) throw new Error('Invalid encrypted format');
  const p = fromB64(fromUtf8(buf.subarray(MAGIC_BYTES.length)));
  if (v === 2) {
    if (p.length < V2_HDR_LEN + 28) throw new Error('Invalid encrypted format');
    const hdr = p.subarray(0, V2_HDR_LEN);
    return { v: 2, hdr, salt: hdr.subarray(8, 24), iv: p.subarray(24, 36), tag: p.subarray(36, 52), ct: p.subarray(52) };
  }
  if (p.length < 44) throw new Error('Invalid encrypted format');
  return { v: 1, hdr: null, salt: p.subarray(0, 16), iv: p.subarray(16, 28), tag: p.subarray(28, 44), ct: p.subarray(44) };
}

// Does the file belong to this path? The IV is HMAC(path, 0, content): after decrypting (the GCM tag
// has already proved the content), recomputing it shows whether the file was moved or swapped.
async function pathTagOk(keys, relPath, parsed, plain) {
  const mac = new Uint8Array(await subtle.sign('HMAC', keys.mac, concat(utf8(relPath), new Uint8Array([0]), plain)));
  return bytesEqual(mac.subarray(0, 12), parsed.iv);
}

async function decryptParsed(keys, p) {
  if (p.v !== 2 || keys.v !== 2) throw new Error('Unsupported format');
  const gcm = { name: 'AES-GCM', iv: p.iv, additionalData: p.hdr };
  return new Uint8Array(await subtle.decrypt(gcm, keys.enc, concat(p.ct, p.tag)));
}

async function decryptBuffer(keys, buf) {
  return decryptParsed(keys, parseEncrypted(buf));
}

// ---- Encrypted notes in the editor (CodeMirror 6, provided by Obsidian) ----
// An encrypted note open in the editor (private folder closed, damaged, another password…) is shown as a
// locked card, and every edit made by the user is refused. Obsidian reloading the note from disk (after
// decrypting or restoring it) is not a user edit, so it goes through.
let cmState = null;
let cmView = null;
try {
  cmState = require('@codemirror/state');
  cmView = require('@codemirror/view');
} catch (_) {
  cmState = null;
  cmView = null;
}
const CM_USER_EDITS = ['input', 'delete', 'move', 'undo', 'redo'];

// cipherStartIn for an editor document, reading only the lines it needs (it runs on every change).
function cipherStartInDoc(doc) {
  if (!doc || !doc.length) return -1;
  let n = 1;
  if (/^---[ \t]*$/.test(doc.line(1).text)) {
    const max = Math.min(doc.lines, 400);
    let i = 2;
    while (i <= max && !/^---[ \t]*$/.test(doc.line(i).text)) i++;
    if (i > max) return -1;
    n = i + 1;
    while (n <= doc.lines && n < i + 20 && !doc.line(n).text.trim()) n++;
    if (n > doc.lines) return -1;
  }
  const L = doc.line(n);
  if (L.length > 40 || !/VAULT-LOCK|LOCK v[12]/.test(L.text)) return -1;
  return cipherLikeText(doc.sliceString(L.from, Math.min(doc.length, L.from + 4200))) ? L.from : -1;
}

// The encrypted text exactly as the plugin writes it (the mark line and complete base64), as editor text.
function strictCipherText(s) {
  const nl = s.indexOf('\n');
  if (nl < 0 || !/^%%VAULT-LOCK v[12]%%[ \t]*\r?$/.test(s.slice(0, nl))) return false;
  const b = s.slice(nl + 1).replace(/\s+/g, '');
  return b.length > 0 && b.length % 4 === 0 && /^[A-Za-z0-9+/]+={0,2}$/.test(b);
}

// Is this editor change allowed? (field: the state field below, with the start of the encrypted text)
function editAllowed(tr, field, plugin) {
  if (!tr.docChanged) return true;
  const was = tr.startState.field(field, false);
  const user = CM_USER_EDITS.some((e) => tr.isUserEvent(e));
  if (was && was.start >= 0) {
    if (!user) {
      // Not typed by the user: Obsidian reloading the note from disk, or another plugin (Linter, a template…).
      // Allowed if the note is now decrypted, or if its encrypted text is still complete (reloaded, or
      // properties added on top, which are dropped when decrypting). Anything that cuts into it is refused.
      const nd = tr.newDoc;
      const ns = cipherStartInDoc(nd);
      return ns < 0 || strictCipherText(nd.sliceString(ns));
    }
    if (plugin) plugin.noteEditBlocked();
    return false;
  }
  // an undo or redo that would bring the encrypted text back into a note that is now decrypted
  if ((tr.isUserEvent('undo') || tr.isUserEvent('redo')) && cipherStartInDoc(tr.newDoc) >= 0) return false;
  return true;
}

function lockedEditorExtension(plugin) {
  if (!cmState || !cmView) return [];
  const { StateField, EditorState, Prec } = cmState;
  const { EditorView, Decoration, WidgetType } = cmView;
  if (!StateField || !EditorState || !EditorView || !Decoration || !WidgetType) return [];
  class LockedCard extends WidgetType {
    eq() { return true; }
    toDOM(view) {
      let rel = '';
      try {
        const info = obsidian.editorInfoField ? view.state.field(obsidian.editorInfoField, false) : null;
        rel = info && info.file ? info.file.path : '';
      } catch (_) { /* ignore */ }
      return plugin.lockedCard(rel);
    }
    ignoreEvent() { return true; }
  }
  const build = (st) => {
    const start = cipherStartInDoc(st.doc);
    const deco = start < 0
      ? Decoration.none
      : Decoration.set([Decoration.replace({ widget: new LockedCard(), block: true }).range(start, st.doc.length)]);
    return { start, deco };
  };
  const field = StateField.define({
    create: build,
    update: (v, tr) => (tr.docChanged ? build(tr.state) : v),
    provide: (f) => [
      EditorView.decorations.from(f, (v) => v.deco),
      EditorView.atomicRanges.of((view) => view.state.field(f).deco),
    ],
  });
  const ext = [field, EditorState.changeFilter.of((tr) => editAllowed(tr, field, plugin))];
  return Prec && Prec.highest ? Prec.highest(ext) : ext;
}

async function gitBlobSha(buf) {
  return hex(new Uint8Array(await subtle.digest('SHA-1', concat(utf8(`blob ${buf.length}\0`), buf))));
}

// ---- GitHub repository format 3 (2.0) ----
// The name of a file on GitHub: HMAC-SHA256 of its path (UTF-8) with a key of its own, derived from the
// vault key with HKDF; the first 160 bits, in hex. Without the key, names say nothing about the paths.
async function nameKeyOf(keys) {
  if (!keys._nk) {
    const base = await subtle.importKey('raw', keys.raw, 'HKDF', false, ['deriveKey']);
    keys._nk = await subtle.deriveKey(
      { name: 'HKDF', hash: 'SHA-256', salt: new Uint8Array(0), info: utf8('vault-lock 2.0 file names') },
      base,
      { name: 'HMAC', hash: 'SHA-256', length: 256 },
      false,
      ['sign']
    );
  }
  return keys._nk;
}

async function remoteNameOf(keys, rel) {
  const mac = new Uint8Array(await subtle.sign('HMAC', await nameKeyOf(keys), utf8(rel)));
  return BLOB_DIR + '/' + hex(mac.subarray(0, 20));
}

// ---- Copy of Obsidian's settings on GitHub (2.1) ----
// A settings file is named like a note, with the path SETTINGS_TAG + its path inside the config folder.
async function settingsNameOf(keys, rel) {
  const mac = new Uint8Array(await subtle.sign('HMAC', await nameKeyOf(keys), utf8(SETTINGS_TAG + rel)));
  return SETTINGS_DIR + '/' + hex(mac.subarray(0, 20));
}

// Which part of the settings a file of the config folder belongs to (null: never copied).
//   options: the files directly in the folder (general settings, hotkeys, core plugins and their settings…)
//            and other folders that plugins create there
//   plugins: community plugins (plugins/<folder>/…) and the list of enabled ones
//   appearance: appearance.json, themes and CSS snippets
//   layout: the tabs, splits and sidebars (workspace.json, workspace-mobile.json)
function settingsKindOf(rel) {
  const segs = String(rel).split('/');
  const last = segs[segs.length - 1].toLowerCase();
  if (SETTINGS_JUNK.has(last) || rel.endsWith(TMP_EXT)) return null;
  if (segs.some((s) => s === '.git' || s === 'node_modules')) return null;
  if (settingsCacheDir(segs.slice(0, -1))) return null;
  if (segs.length === 1) {
    if (rel === 'workspace.json' || rel === 'workspace-mobile.json') return 'layout';
    if (rel === 'appearance.json') return 'appearance';
    if (rel === 'community-plugins.json') return 'plugins';
    return 'options';
  }
  if (segs[0] === 'plugins') return segs.length >= 3 ? 'plugins' : null;
  if (segs[0] === 'themes' || segs[0] === 'snippets') return 'appearance';
  return 'options';
}

// Is this folder a plugin's cache folder, or inside one? dirSegs: the folder's path inside the config folder, split.
function settingsCacheDir(dirSegs) {
  if (dirSegs[0] !== 'plugins' || dirSegs.length < 3) return false;
  return dirSegs.slice(2).some((x) => SETTINGS_CACHE_DIRS.has(String(x).toLowerCase()));
}

// A path inside the config folder that can be written safely (it never leaves the folder).
function safeSettingsPath(p) {
  if (!p || typeof p !== 'string' || p.length > 500) return false;
  if (p.startsWith('/') || p.includes('\\') || p.includes(':')) return false;
  if (/[\u0000-\u001f\u007f]/.test(p)) return false;
  return !p.split('/').some((s) => s === '' || s === '.' || s === '..');
}

// The settings file list: { v: 1, seq, t, dev, name, plat, f: { "settings/<name>": [path, sha, size] } }
function parseSettingsIndex(j) {
  if (!j || j.v !== SETTINGS_FORMAT || !Number.isSafeInteger(j.seq) || j.seq < 1 || !j.f || typeof j.f !== 'object' || Array.isArray(j.f)) {
    throw new Error('invalid settings list');
  }
  const files = new Map();
  for (const [n, e] of Object.entries(j.f)) {
    if (!SETTINGS_NAME_RE.test(n) || !Array.isArray(e) || !safeSettingsPath(e[0]) || typeof e[1] !== 'string' || !/^[0-9a-f]{40}$/.test(e[1])) {
      throw new Error('invalid settings list entry');
    }
    files.set(n, { p: e[0], s: e[1], n: typeof e[2] === 'number' && e[2] >= 0 ? e[2] : 0 });
  }
  return {
    seq: j.seq,
    t: typeof j.t === 'number' && j.t > 0 ? j.t : 0,
    dev: typeof j.dev === 'string' ? j.dev : null,
    name: typeof j.name === 'string' ? j.name.slice(0, DEVICE_NAME_MAX) : '',
    plat: j.plat === 'mobile' ? 'mobile' : 'desktop',
    files,
  };
}

function settingsIndexText(ix) {
  const f = {};
  for (const n of [...ix.files.keys()].sort()) {
    const e = ix.files.get(n);
    f[n] = [e.p, e.s, e.n || 0];
  }
  return JSON.stringify({ v: SETTINGS_FORMAT, seq: ix.seq, t: ix.t, dev: ix.dev || null, name: ix.name || '', plat: ix.plat, f });
}

// Two JSON values compared without caring about the order of a list of names (enabled plugins, snippets).
function settingsCanon(x) {
  if (Array.isArray(x)) return x.every((v) => typeof v === 'string') ? JSON.stringify([...x].sort()) : '[' + x.map(settingsCanon).join(',') + ']';
  if (x && typeof x === 'object') return '{' + Object.keys(x).sort().map((k) => JSON.stringify(k) + ':' + settingsCanon(x[k])).join(',') + '}';
  return JSON.stringify(x);
}

// The plugin folder of a settings path ("plugins/<folder>/…"), or null.
function settingsPluginDir(rel) {
  const m = /^plugins\/([^/]+)\//.exec(rel);
  return m ? m[1] : null;
}

// Padmé (Nikitin et al., "Reducing Metadata Leakage from Encrypted Files and Communication with PURBs",
// 2019): the length rounded up so that only a few distinct sizes exist (at most 12 % larger).
function padmeLen(L) {
  if (L < 2) return L;
  const E = L.toString(2).length - 1; // floor(log2 L)
  const S = E.toString(2).length; // floor(log2 E) + 1
  const unit = 2 ** Math.max(0, E - S);
  return Math.ceil(L / unit) * unit;
}

// The copy of an encrypted file that goes to GitHub: padded with line breaks up to a Padmé length (the
// format ignores whitespace). The same input always gives the same output, also when already padded.
function ghPad(buf) {
  if (!magicVersion(buf)) return buf;
  let end = buf.length;
  while (end > 0 && (buf[end - 1] === 10 || buf[end - 1] === 13 || buf[end - 1] === 32)) end--;
  const out = new Uint8Array(padmeLen(end + 1));
  out.set(buf.subarray(0, end), 0);
  out.fill(10, end);
  return out;
}

// The file list (manifest): { v: 3, repo, seq, cfg, f: { name: [path, sha, mtime, hash, ctime] } }
function parseManifest(j) {
  if (!j || j.v !== REPO_FORMAT || typeof j.repo !== 'string' || !/^[0-9a-f]{32}$/.test(j.repo) ||
      !Number.isSafeInteger(j.seq) || j.seq < 1 || !j.f || typeof j.f !== 'object' || Array.isArray(j.f)) {
    throw new Error('invalid file list');
  }
  const files = new Map();
  for (const [n, e] of Object.entries(j.f)) {
    if (!NAME_RE.test(n) || !Array.isArray(e) || typeof e[0] !== 'string' || !e[0] || typeof e[1] !== 'string' || !/^[0-9a-f]{40}$/.test(e[1])) {
      throw new Error('invalid file list entry');
    }
    const m = typeof e[2] === 'number' && e[2] > 0 ? e[2] : 0;
    const h = m && typeof e[3] === 'string' ? e[3] : '';
    files.set(n, { p: e[0], s: e[1], m: h ? m : 0, h, c: h && typeof e[4] === 'number' && e[4] > 0 ? e[4] : 0 });
  }
  return { repo: j.repo, seq: j.seq, cfg: j.cfg && typeof j.cfg === 'object' ? j.cfg : null, files, by: parseListBy(j.by) };
}

// 2.1.7: "by" in the file list: the device that wrote it and when ({ d: device id or '', t: ms }). Optional (lists
// written before 2.1.7 have none); a malformed one is ignored, it only feeds the status bar.
function parseListBy(b) {
  if (!b || typeof b !== 'object' || typeof b.t !== 'number' || !(b.t > 0)) return null;
  const d = typeof b.d === 'string' && /^[0-9a-f]{8,32}$/.test(b.d) ? b.d : '';
  return { d, t: b.t };
}

function manifestText(repo, seq, cfg, files, by) {
  const f = {};
  for (const n of [...files.keys()].sort()) {
    const e = files.get(n);
    f[n] = e.m > 0 && e.h ? (e.c > 0 ? [e.p, e.s, e.m, e.h, e.c] : [e.p, e.s, e.m, e.h]) : [e.p, e.s];
  }
  return JSON.stringify(by ? { v: REPO_FORMAT, repo, seq, cfg, by, f } : { v: REPO_FORMAT, repo, seq, cfg, f });
}

// The files part of a list, comparable (same files and dates = same text).
function filesText(files) {
  return JSON.stringify([...files.keys()].sort().map((n) => {
    const e = files.get(n);
    return [n, e.p, e.s, e.m || 0, e.h || '', e.c || 0];
  }));
}

// ---- 2.1.5: compressed file list (list format 4) ----
// Format 3 (2.0 to 2.1.4): the JSON above, as it is. Format 4: LIST_ZMARK + zlib (RFC 1950) of the JSON
// { v: 4, repo, seq, cfg, f: [[path, sha, mtime, hash, ctime] or [path, sha], ...] }, sorted by path and without
// the names on GitHub: every reader computes them from the paths with the key (it already checked them that
// way). On GitHub it takes about 70 % less, and a list is written on every sync with changes. It is written
// only when every device in the table reads it (device field "reads"); otherwise format 3, which every
// version reads. Compressing before encrypting costs nothing in security here: the list is authenticated and
// only your devices write it; an attack of the CRIME kind would need someone who reads your private repository
// to get many names of their choosing into the list and compare its sizes, which the padding also blurs.
const LIST_FORMAT_ZIP = 4;
const LIST_ZMARK = new Uint8Array([0, 86, 76, 90]); // "\0VLZ": a JSON text never starts with a NUL
const LIST_MAX = 64 * 1024 * 1024; // a list larger than this once decompressed is refused (broken or hostile)
let FORCE_ZSTREAMS = false; // tests: use CompressionStream as on phones, also on a computer

function nodeZlib() {
  if (FORCE_ZSTREAMS || !Platform.isDesktopApp) return null;
  try { return require('zlib'); } catch (_) { return null; }
}
function canDeflate() { return !!nodeZlib() || typeof CompressionStream === 'function'; }
function canInflate() { return !!nodeZlib() || typeof DecompressionStream === 'function'; }

async function zlibDeflate(bytes) {
  const z = nodeZlib();
  if (z) return new Uint8Array(z.deflateSync(bytes, { level: 9 }));
  const s = new Blob([bytes]).stream().pipeThrough(new CompressionStream('deflate'));
  return new Uint8Array(await new Response(s).arrayBuffer());
}

async function zlibInflate(bytes, max) {
  const z = nodeZlib();
  if (z) {
    try { return new Uint8Array(z.inflateSync(bytes, { maxOutputLength: max })); } catch (_) { throw new Error('file list not readable'); }
  }
  const reader = new Blob([bytes]).stream().pipeThrough(new DecompressionStream('deflate')).getReader();
  const parts = [];
  let n = 0;
  for (;;) {
    let r;
    try { r = await reader.read(); } catch (_) { throw new Error('file list not readable'); }
    const { done, value } = r;
    if (done) break;
    n += value.length;
    if (n > max) {
      try { await reader.cancel(); } catch (_) { /* ignore */ }
      throw new Error('file list not readable');
    }
    parts.push(value);
  }
  const out = new Uint8Array(n);
  let o = 0;
  for (const p of parts) { out.set(p, o); o += p.length; }
  return out;
}

function isZippedList(plain) {
  return !!plain && plain.length >= LIST_ZMARK.length && LIST_ZMARK.every((b, i) => plain[i] === b);
}

// The plaintext of the file list: format 4 (compressed) or 3.
async function manifestPlain(repo, seq, cfg, files, zip, by) {
  if (!zip) return utf8(manifestText(repo, seq, cfg, files, by));
  const f = [...files.values()]
    .sort((a, b) => (a.p < b.p ? -1 : a.p > b.p ? 1 : 0))
    .map((e) => (e.m > 0 && e.h ? (e.c > 0 ? [e.p, e.s, e.m, e.h, e.c] : [e.p, e.s, e.m, e.h]) : [e.p, e.s]));
  const z = await zlibDeflate(utf8(JSON.stringify(by ? { v: LIST_FORMAT_ZIP, repo, seq, cfg, by, f } : { v: LIST_FORMAT_ZIP, repo, seq, cfg, f })));
  const out = new Uint8Array(LIST_ZMARK.length + z.length);
  out.set(LIST_ZMARK, 0);
  out.set(z, LIST_ZMARK.length);
  return out;
}

// The file list from its decrypted bytes, in either format, as parseManifest gives it (files by name on GitHub;
// zip = it was format 4). nameOf(path) gives a name on GitHub. Throws on anything malformed.
async function readManifestPlain(plain, nameOf) {
  if (!isZippedList(plain)) return parseManifest(JSON.parse(fromUtf8(plain)));
  if (!canInflate()) {
    const e = new Error('This device cannot read the compressed file list (on iPhone or iPad it needs iOS 16.4 or later).');
    e.cannotInflate = true;
    throw e;
  }
  const j = JSON.parse(fromUtf8(await zlibInflate(plain.subarray(LIST_ZMARK.length), LIST_MAX)));
  if (!j || j.v !== LIST_FORMAT_ZIP || !Array.isArray(j.f)) throw new Error('invalid file list');
  const f = Object.create(null);
  for (const e of j.f) {
    if (!Array.isArray(e) || typeof e[0] !== 'string' || !e[0]) throw new Error('invalid file list entry');
    const n = await nameOf(e[0]);
    if (f[n]) throw new Error('a file appears twice in the file list');
    f[n] = e;
  }
  const m = parseManifest({ v: REPO_FORMAT, repo: j.repo, seq: j.seq, cfg: j.cfg, by: j.by, f });
  m.zip = true;
  return m;
}

function securityError(why) {
  const e = new Error(
    `${why.charAt(0).toUpperCase() + why.slice(1)}. Nothing was synced. If you did not cause it, someone with access to your repository may have changed it: review its history on GitHub.`
  );
  e.security = true;
  return e;
}

async function sha256hex(s) {
  return hex(new Uint8Array(await subtle.digest('SHA-256', utf8(s))));
}

// ---------------------------------------------------------------------------
// Argon2id (RFC 9106, v1.3) — key derivation for the v2 format.
// Fast path: WebAssembly built from argon2/argon2id.c with argon2/build.sh (clang
// 18.1.3; rebuilding gives exactly these bytes). The module imports nothing, so it
// can only compute; that is checked before using it.
// Fallback: the same algorithm in plain JavaScript (slower) if WebAssembly is
// unavailable. Before the first use, both are checked against the official
// RFC 9106 test vector; a key is never derived with an implementation that fails it.
// ---------------------------------------------------------------------------
const ARGON2_WASM_B64 = 'AGFzbQEAAAABKARgDn9/f39/f39/f39/f39/AX9gAn9/AGAGf39/f39/AGAEf39/fwADBwYAAQEBAgMEBQFwAQEBBQMBAAIGDwJ/AUHAiQQLfwBBwIkECwcoAwZtZW1vcnkCAA1hcmdvbjJpZF9oYXNoAAALX19oZWFwX2Jhc2UDAQquTAaYFQYDfwF+BX8JfgN/An4jgICAgABBsCprIg4kgICAgABBfyEPAkAgDUUNACAGQQhJDQAgAEUNACACQYCAgHhqQYGAgHhJDQAgDEEESQ0AIA5C+cL4m5Gjs/DbADcDwCggDkLr+obav7X2wR83A7goIA5Cn9j52cKR2oKbfzcDsCggDkLRhZrv+s+Uh9EANwOoKCAOQvHt9Pilp/2npX83A6AoIA5Cq/DT9K/uvLc8NwOYKCAOQrvOqqbY0Ouzu383A5AoIA5CADcD0CggDkLIkveV/8z5hOoANwOIKCAOQoCAgICACDcD2CkgDkIANwPIKCAOQYgoaiACEIGAgIAAIA5BiChqIAwQgYCAgAAgDkGIKGogARCBgICAACAOQYgoaiAAEIGAgIAAIA5BiChqQRMQgYCAgAAgDkGIKGpBAhCBgICAACAOQYgoaiAEEIGAgIAAIAJBA3QiDyABIA8gAUsbIAJBAnRuIAJsQQJ0IhAgAm4hDwJAIARFDQADQAJAIA4oAtgpIgFBgAFHDQAgDiAOKQPIKCIRQoABfDcDyCgCQCARQoB/VA0AIA4gDikD0ChCAXw3A9AoC0EAIQEgDkGIKGpBABCCgICAAAsgDiABQQFqNgLYKSAOQYgoaiABakHQAGogAy0AADoAACADQQFqIQMgBEF/aiIEDQALCyAPQQJ2IQMgDkGIKGogBhCBgICAAANAAkAgDigC2CkiAUGAAUcNACAOIA4pA8goIhFCgAF8NwPIKAJAIBFCgH9UDQAgDiAOKQPQKEIBfDcD0CgLQQAhASAOQYgoakEAEIKAgIAACyAOIAFBAWo2AtgpIA5BiChqIAFqQdAAaiAFLQAAOgAAIAVBAWohBSAGQX9qIgYNAAsgDkGIKGogCBCBgICAAAJAIAhFDQADQAJAIA4oAtgpIgFBgAFHDQAgDiAOKQPIKCIRQoABfDcDyCgCQCARQoB/VA0AIA4gDikD0ChCAXw3A9AoC0EAIQEgDkGIKGpBABCCgICAAAsgDiABQQFqNgLYKSAOQYgoaiABakHQAGogBy0AADoAACAHQQFqIQcgCEF/aiIIDQALCyAOQYgoaiAKEIGAgIAAAkAgCkUNAANAAkAgDigC2CkiAUGAAUcNACAOIA4pA8goIhFCgAF8NwPIKAJAIBFCgH9UDQAgDiAOKQPQKEIBfDcD0CgLQQAhASAOQYgoakEAEIKAgIAACyAOIAFBAWo2AtgpIA5BiChqIAFqQdAAaiAJLQAAOgAAIAlBAWohCSAKQX9qIgoNAAsLIAJBASACQQFLGyESIA1BgAhqIRMgDkGIKGogDkHgKWoQg4CAgABBACEKA0AgDkEANgCAGCAOIAo6AIQYIA4gCkEYdiIIOgCHGCAOIApBEHYiBDoAhhggDiAKQQh2IhQ6AIUYIA5BgCBqQYAIIA5B4ClqQcAAIA5BgBhqQQgQhICAgAAgDSAKIA9sQQp0IhVqIQdBACEGQQAhCQNAIAcgCUEDdGoiASAOQYAgaiAGaiIFKQMANwMAIAFBCGogBUEIaikDADcDACABQRBqIAVBEGopAwA3AwAgAUEYaiAFQRhqKQMANwMAIAlBBGohCSAGQSBqIgZBgAhHDQALIA4gCDoAhxggDiAEOgCGGCAOIBQ6AIUYIA4gCjoAhBggDkEBNgCAGCAOQYAgakGACCAOQeApakHAACAOQYAYakEIEISAgIAAIBMgFWohB0EAIQZBACEJA0AgByAJQQN0aiIBIA5BgCBqIAZqIgUpAwA3AwAgAUEIaiAFQQhqKQMANwMAIAFBEGogBUEQaikDADcDACABQRhqIAVBGGopAwA3AwAgCUEEaiEJIAZBIGoiBkGACEcNAAsgCkEBaiIKIBJHDQALQQAhBQNAIA5BgBhqIAVqIgFCADcDACABQThqQgA3AwAgAUEwakIANwMAIAFBKGpCADcDACABQSBqQgA3AwAgAUEYakIANwMAIAFBEGpCADcDACABQQhqQgA3AwAgBUHAAGoiBUGACEcNAAsgDyADayETIA8gA0F/c2ohFiASrSEXIAOtIRggD60hGSAArSEaIBCtIRtBACEUA0AgFEEARyESQgAhHANAQgAhHUIAIBxCAXwiHiAYfiAcQgNRG0IAIBQbIR8gFCAcpyIBciIVRSIFIBRFIBxCAlRxIgpxISAgAyABbCIQQX9qISEgBUEBdCEiA0AgIiEBAkAgCkUNAEEAIQUDQCAOQYAQaiAFaiIBQgA3AwAgAUE4akIANwMAIAFBMGpCADcDACABQShqQgA3AwAgAUEgakIANwMAIAFBGGpCADcDACABQRBqQgA3AwAgAUEIakIANwMAIAVBwABqIgVBgAhHDQALIA5CAjcDqBAgDiAaNwOgECAOIBs3A5gQIA4gHDcDkBAgDiAdNwOIECAOQgA3A4AQICIhASAgRQ0AIA4gDikDsBBCAXw3A7AQIA5BgBhqIA5BgBBqIA5BgAhqQQAQhYCAgAAgDkGAGGogDkGACGogDkGACGpBABCFgICAAEECIQELAkAgASADTw0AIA8gHaciCGwgEGohBCAOKQOwECEjA0AgBCABaiIGQQAgDyAGIA9wG2pBf2ohBwJAAkAgCkUNAAJAIAFB/wBxIgUNACAOICNCAXwiIzcDsBAgDkGAGGogDkGAEGogDkGACGpBABCFgICAACAOQYAYaiAOQYAIaiAOQYAIakEAEIWAgIAACyAOQYAIaiAFQQN0aiEFDAELIA0gB0EKdGohBQsgBSkDACERIAghBQJAIBVFDQAgEUIgiKcgAnAhBQsgBa0hJAJAAkAgFA0AAkAgHEIAUg0AIAFBf2ohCQwCCwJAIB0gJFINACAhIAFqIQkMAgsgECABRWshCQwBCwJAIB0gJFINACAWIAFqIQkMAQsgEyABRWshCQsgDSAHQQp0aiANIAUgD2wgHyAJIBFC/////w+DIhEgEX5CIIggCa1+QiCIp0F/c2qtfCAZgqdqQQp0aiANIAZBCnRqIBIQhYCAgAAgAUEBaiIBIANJDQALCyAdQgF8Ih0gF1INAAsgHiEcIB5CBFINAAsgFEEBaiIUIABHDQALIA9BB3QhAyANIA9BCnRqQYB4aiEJQQAhD0EAIQYDQCAOIA9qIgEgCSAGQQN0aiIFKQMANwMAIAFBCGogBUEIaikDADcDACABQRBqIAVBEGopAwA3AwAgAUEYaiAFQRhqKQMANwMAIAZBBGohBiAPQSBqIg9BgAhHDQALAkAgAkEBTQ0AIA1BgHhqIQpBASEHA0AgCiADIAdBAWoiB2xBA3RqIQlBACENQQAhDwNAIA4gDWoiASABKQMAIAkgD0EDdGoiBSkDAIU3AwAgAUEIaiIGIAYpAwAgBUEIaikDAIU3AwAgAUEQaiIGIAYpAwAgBUEQaikDAIU3AwAgAUEYaiIBIAEpAwAgBUEYaikDAIU3AwAgD0EEaiEPIA1BIGoiDUGACEcNAAsgByACRw0ACwtBACEBA0AgDkGAIGogAWogDiABaikDADcDACABQQhqIgFBgAhHDQALQQAhDyALIAwgDkGAIGpBgAhBAEEAEISAgIAACyAOQbAqaiSAgICAACAPC5kDAwF/AX4CfwJAIAAoAtABIgJBgAFHDQAgACAAKQNAIgNCgAF8NwNAAkAgA0KAf1QNACAAIAApA0hCAXw3A0gLQQAhAiAAQQAQgoCAgAALIAFBCHYhBCAAIAJBAWo2AtABIAAgAmpB0ABqIAE6AAACQCAAKALQASICQYABRw0AIAAgACkDQCIDQoABfDcDQAJAIANCgH9UDQAgACAAKQNIQgF8NwNIC0EAIQIgAEEAEIKAgIAACyABQRB2IQUgACACQQFqNgLQASAAIAJqQdAAaiAEOgAAAkAgACgC0AEiAkGAAUcNACAAIAApA0AiA0KAAXw3A0ACQCADQoB/VA0AIAAgACkDSEIBfDcDSAtBACECIABBABCCgICAAAsgACACQQFqNgLQASAAIAJqQdAAaiAFOgAAAkAgACgC0AEiAkGAAUcNACAAIAApA0AiA0KAAXw3A0ACQCADQoB/VA0AIAAgACkDSEIBfDcDSAtBACECIABBABCCgICAAAsgACACQQFqNgLQASAAIAJqQdAAaiABQRh2OgAAC78KAgF/FH4jgICAgABBgAFrIgIgACkAUDcDACACIABB2ABqKQAANwMIIAIgAEHgAGopAAA3AxAgAiAAQegAaikAADcDGCACIABB8ABqKQAANwMgIAIgAEH4AGopAAA3AyggAiAAQYABaikAADcDMCACIABBiAFqKQAANwM4IAIgAEGQAWopAAA3A0AgAiAAQZgBaikAADcDSCACIABBoAFqKQAANwNQIAIgAEGoAWopAAA3A1ggAiAAQbABaikAADcDYCACIABBuAFqKQAANwNoIAIgAEHAAWopAAA3A3AgAiAAQcgBaikAADcDeEKUhfmlwMqJvmBC6/qG2r+19sEfIAEbIQMgACkDSEKf2PnZwpHagpt/hSEEIAApA0BC0YWa7/rPlIfRAIUhBSAAKQM4IQYgACkDMCEHIAApAyghCCAAKQMgIQkgACkDGCEKIAApAxAhCyAAKQMIIQwgACkDACENQvHt9Pilp/2npX8hDkL5wvibkaOz8NsAIQ9Cq/DT9K/uvLc8IRBCu86qptjQ67O7fyERQoiS853/zPmE6gAhEkEAIQEDQCAOIA8gBiAKfCACIAFBhoiAgABqLQAAQQN0aikDAHwiCoVCIIkiD3wiDiAGhUIoiSIGIAp8IAIgAUGHiICAAGotAABBA3RqKQMAfCITIBIgBSAJIA18IAIgAUGAiICAAGotAABBA3RqKQMAfCIKhUIgiSIFfCINIAmFQiiJIgkgCnwgAiABQYGIgIAAai0AAEEDdGopAwB8IhQgBYVCMIkiBSANfCINIAmFQgGJIgl8IAIgAUGOiICAAGotAABBA3RqKQMAfCIKIBAgAyAHIAt8IAIgAUGEiICAAGotAABBA3RqKQMAfCILhUIgiSIDfCIQIAeFQiiJIgcgC3wgAiABQYWIgIAAai0AAEEDdGopAwB8IgsgA4VCMIkiFYVCIIkiAyARIAQgCCAMfCACIAFBgoiAgABqLQAAQQN0aikDAHwiDIVCIIkiBHwiESAIhUIoiSIIIAx8IAIgAUGDiICAAGotAABBA3RqKQMAfCIMIASFQjCJIgQgEXwiFnwiESAJhUIoiSIJIAp8IAIgAUGPiICAAGotAABBA3RqKQMAfCIKIAOFQjCJIgMgEXwiESAJhUIBiSEJIBMgD4VCMIkiDyAOfCIOIAaFQgGJIgYgC3wgAiABQYyIgIAAai0AAEEDdGopAwB8IgsgBIVCIIkiBCANfCINIAaFQiiJIgYgC3wgAiABQY2IgIAAai0AAEEDdGopAwB8IgsgBIVCMIkiBCANfCISIAaFQgGJIQYgFSAQfCINIAeFQgGJIgcgDHwgAiABQYqIgIAAai0AAEEDdGopAwB8IgwgBYVCIIkiBSAOfCIOIAeFQiiJIgcgDHwgAiABQYuIgIAAai0AAEEDdGopAwB8IgwgBYVCMIkiBSAOfCIOIAeFQgGJIQcgFiAIhUIBiSIIIBR8IAIgAUGIiICAAGotAABBA3RqKQMAfCIQIA+FQiCJIg8gDXwiEyAIhUIoiSIIIBB8IAIgAUGJiICAAGotAABBA3RqKQMAfCINIA+FQjCJIg8gE3wiECAIhUIBiSEIIAFBEGoiAUHAAUcNAAsgACANIAApAwCFIBKFNwMAIAAgDCAAKQMIhSARhTcDCCAAIAsgACkDEIUgEIU3AxAgACAKIAApAxiFIA6FNwMYIAAgCSAAKQMghSAFhTcDICAAIAggACkDKIUgBIU3AyggACAHIAApAzCFIAOFNwMwIAAgBiAAKQM4hSAPhTcDOAuFAwUBfwF+AX8BfgR/I4CAgIAAQcAAayICJICAgIAAIAAgACkDQCIDIAAoAtABIgStfCIFNwNAAkAgBSADWg0AIAAgACkDSEIBfDcDSAsCQCAEQf8ASw0AIARB/wBzIQYCQAJAQQAgBGtBA3EiBw0AIAQhCAwBCyAAQdAAaiEJA0AgACAEQQFqIgg2AtABIAkgBGpBADoAACAIIQQgB0F/aiIHDQALCyAGQQNJDQADQCAAIAhBAWo2AtABIAAgCGoiBEHQAGpBADoAACAAIAhBAmo2AtABIARB0QBqQQA6AAAgACAIQQNqNgLQASAEQdIAakEAOgAAIAAgCEEEaiIINgLQASAEQdMAakEAOgAAIAhBgAFHDQALCyAAQQEQgoCAgABBACEIA0AgAiAIaiAAIAhqKQMANwMAIAhBCGoiCEHAAEcNAAsCQCAAKALUAUUNAEEAIQgDQCABIAhqIAIgCGotAAA6AAAgCEEBaiIIIAAoAtQBSQ0ACwsgAkHAAGokgICAgAAL4w0CAn8BfiOAgICAAEGgAmsiBiSAgICAAAJAAkAgAUHAAEsNACAGQvnC+JuRo7Pw2wA3A4ABIAZC6/qG2r+19sEfNwN4IAZCn9j52cKR2oKbfzcDcCAGQtGFmu/6z5SH0QA3A2ggBkLx7fT4paf9p6V/NwNgIAZCq/DT9K/uvLc8NwNYIAZCu86qptjQ67O7fzcDUCAGQgA3A5ABIAYgATYCnAIgBkEANgKYAiAGQgA3A4gBIAYgAa1CiJL3lf/M+YTqAIU3A0ggBkHIAGogARCBgICAAAJAIANFDQADQAJAIAYoApgCIgdBgAFHDQAgBiAGKQOIASIIQoABfDcDiAECQCAIQoB/VA0AIAYgBikDkAFCAXw3A5ABC0EAIQcgBkHIAGpBABCCgICAAAsgBiAHQQFqNgKYAiAGQcgAaiAHakHQAGogAi0AADoAACACQQFqIQIgA0F/aiIDDQALCwJAIAVFDQADQAJAIAYoApgCIgJBgAFHDQAgBiAGKQOIASIIQoABfDcDiAECQCAIQoB/VA0AIAYgBikDkAFCAXw3A5ABC0EAIQIgBkHIAGpBABCCgICAAAsgBiACQQFqNgKYAiAGQcgAaiACakHQAGogBC0AADoAACAEQQFqIQQgBUF/aiIFDQALCyAGQcgAaiAAEIOAgIAADAELIAZC+cL4m5Gjs/DbADcDgAEgBkLr+obav7X2wR83A3ggBkKf2PnZwpHagpt/NwNwIAZC0YWa7/rPlIfRADcDaCAGQvHt9Pilp/2npX83A2AgBkKr8NP0r+68tzw3A1ggBkK7zqqm2NDrs7t/NwNQIAZCADcDkAEgBkLIkveV/8z5hOoANwNIIAZCgICAgIAINwOYAiAGQgA3A4gBIAZByABqIAEQgYCAgAACQCADRQ0AA0ACQCAGKAKYAiIHQYABRw0AIAYgBikDiAEiCEKAAXw3A4gBAkAgCEKAf1QNACAGIAYpA5ABQgF8NwOQAQtBACEHIAZByABqQQAQgoCAgAALIAYgB0EBajYCmAIgBkHIAGogB2pB0ABqIAItAAA6AAAgAkEBaiECIANBf2oiAw0ACwsCQCAFRQ0AA0ACQCAGKAKYAiICQYABRw0AIAYgBikDiAEiCEKAAXw3A4gBAkAgCEKAf1QNACAGIAYpA5ABQgF8NwOQAQtBACECIAZByABqQQAQgoCAgAALIAYgAkEBajYCmAIgBkHIAGogAmpB0ABqIAQtAAA6AAAgBEEBaiEEIAVBf2oiBQ0ACwsgBkHIAGogBhCDgICAAEFgIQQDQCAAIARqQSBqIAYgBGpBIGooAgA2AAAgBEEEaiIEDQALQSAhBQJAIAFBYGoiA0HBAEkNAEEgIQUDQCAGQvnC+JuRo7Pw2wA3A4ABIAZC6/qG2r+19sEfNwN4IAZCn9j52cKR2oKbfzcDcCAGQtGFmu/6z5SH0QA3A2ggBkLx7fT4paf9p6V/NwNgIAZCq/DT9K/uvLc8NwNYIAZCu86qptjQ67O7fzcDUCAGQgA3A5ABIAZCyJL3lf/M+YTqADcDSCAGQoCAgICACDcDmAIgBkIANwOIAUEAIQJBACEEA0ACQCAEQYABRw0AIAYgBikDiAEiCEKAAXw3A4gBAkAgCEKAf1QNACAGIAYpA5ABQgF8NwOQAQtBACEEIAZByABqQQAQgoCAgAALIAYgBEEBajYCmAIgBkHIAGogBGpB0ABqIAYgAmotAAA6AAACQCACQT9GDQAgAkEBaiECIAYoApgCIQQMAQsLIAAgBWohAiAGQcgAaiAGEIOAgIAAQWAhBANAIAIgBGpBIGogBiAEakEgaigCADYAACAEQQRqIgQNAAsgBSAEaiIEQSBqIQUgA0FgaiIDQcEATw0ACyAEQSBqIQULIAZC+cL4m5Gjs/DbADcDgAEgBkLr+obav7X2wR83A3ggBkKf2PnZwpHagpt/NwNwIAZC0YWa7/rPlIfRADcDaCAGQvHt9Pilp/2npX83A2AgBkKr8NP0r+68tzw3A1ggBkK7zqqm2NDrs7t/NwNQIAZCADcDkAFBACECIAZBADYCmAIgBkIANwOIASAGIAM2ApwCIAYgA61CiJL3lf/M+YTqAIU3A0hBACEEA0ACQCAEQYABRw0AIAYgBikDiAEiCEKAAXw3A4gBAkAgCEKAf1QNACAGIAYpA5ABQgF8NwOQAQtBACEEIAZByABqQQAQgoCAgAALIAYgBEEBajYCmAIgBkHIAGogBGpB0ABqIAYgAmotAAA6AAACQCACQT9GDQAgAkEBaiECIAYoApgCIQQMAQsLIAZByABqIAAgBWoQg4CAgAALIAZBoAJqJICAgIAAC8kYGgJ/An4BfwF+AX8BfgF/AX4BfwF+AX8BfgF/AX4BfwJ+AX8BfgF/A34BfwF+AX8BfgF/A34jgICAgABBgBBrIgQkgICAgABBACEFA0AgBEGACGogBWogASAFaikDACAAIAVqKQMAhSIGNwMAAkAgA0UNACACIAVqKQMAIAaFIQYLIAQgBWogBjcDACAFQQhqIgVBgAhHDQALQQAhAwNAIARBgAhqIANqIgUgBUE4aiIBKQMAIgYgBUEYaiIAKQMAIgd8IAdCAYZC/v///x+DIAZC/////w+DfnwiByAFQfgAaiIIKQMAhUIgiSIJIAVB2ABqIgopAwAiC3wgC0IBhkL+////H4MgCUL/////D4N+fCILIAaFQiiJIgYgB3wgBkL/////D4MgB0IBhkL+////H4N+fCIHIAmFQjCJIgkgBUEoaiIMKQMAIg0gBUEIaiIOKQMAIg98IA9CAYZC/v///x+DIA1C/////w+DfnwiDyAFQegAaiIQKQMAhUIgiSIRIAVByABqIhIpAwAiE3wgE0IBhkL+////H4MgEUL/////D4N+fCITIA2FQiiJIg0gD3wgDUL/////D4MgD0IBhkL+////H4N+fCIPIBGFQjCJIhEgE3wgEUL/////D4MgE0IBhkL+////H4N+fCITIA2FQgGJIg0gBUEgaiIUKQMAIhUgBSkDACIWfCAWQgGGQv7///8fgyAVQv////8Pg358IhYgBUHgAGoiFykDAIVCIIkiGCAFQcAAaiIZKQMAIhp8IBpCAYZC/v///x+DIBhC/////w+DfnwiGiAVhUIoiSIVIBZ8IBVC/////w+DIBZCAYZC/v///x+DfnwiFnwgDUL/////D4MgFkIBhkL+////H4N+fCIbhUIgiSIcIAVBMGoiHSkDACIeIAVBEGoiHykDACIgfCAgQgGGQv7///8fgyAeQv////8Pg358IiAgBUHwAGoiISkDAIVCIIkiIiAFQdAAaiIFKQMAIiN8ICNCAYZC/v///x+DICJC/////w+DfnwiIyAehUIoiSIeICB8IB5C/////w+DICBCAYZC/v///x+DfnwiICAihUIwiSIiICN8ICJC/////w+DICNCAYZC/v///x+DfnwiI3wgHEL/////D4MgI0IBhkL+////H4N+fCIkIA2FQiiJIg0gG3wgDUL/////D4MgG0IBhkL+////H4N+fCIbNwMAIAggGyAchUIwiSIbNwMAIAUgGyAkfCAbQv////8PgyAkQgGGQv7///8fg358Ihs3AwAgDCAbIA2FQgGJNwMAIBcgCSALfCAJQv////8PgyALQgGGQv7///8fg358IgkgIyAehUIBiSILIA98IAtC/////w+DIA9CAYZC/v///x+DfnwiDSAWIBiFQjCJIg+FQiCJIhZ8IAlCAYZC/v///x+DIBZC/////w+DfnwiGCALhUIoiSILIA18IAtC/////w+DIA1CAYZC/v///x+DfnwiGyAWhUIwiSINNwMAIA4gGzcDACAKIA0gGHwgDUL/////D4MgGEIBhkL+////H4N+fCINNwMAIB0gDSALhUIBiTcDACAQIAkgBoVCAYkiBiAgfCAGQv////8PgyAgQgGGQv7///8fg358IgkgEYVCIIkiCyAPIBp8IA9C/////w+DIBpCAYZC/v///x+DfnwiDXwgC0L/////D4MgDUIBhkL+////H4N+fCIPIAaFQiiJIgYgCXwgBkL/////D4MgCUIBhkL+////H4N+fCIRIAuFQjCJIgk3AwAgHyARNwMAIBkgCSAPfCAJQv////8PgyAPQgGGQv7///8fg358Igk3AwAgASAJIAaFQgGJNwMAICEgByANIBWFQgGJIgZ8IAdCAYZC/v///x+DIAZC/////w+DfnwiByAihUIgiSIJIBN8IAlC/////w+DIBNCAYZC/v///x+DfnwiCyAGhUIoiSIGIAd8IAZC/////w+DIAdCAYZC/v///x+DfnwiDSAJhUIwiSIHNwMAIAAgDTcDACASIAcgC3wgB0L/////D4MgC0IBhkL+////H4N+fCIHNwMAIBQgByAGhUIBiTcDACADQYABaiIDQYAIRw0AC0EAIQMDQCAEQYAIaiADaiIFIAVBiANqIgEpAwAiBiAFQYgBaiIAKQMAIgd8IAdCAYZC/v///x+DIAZC/////w+DfnwiByAFQYgHaiIIKQMAhUIgiSIJIAVBiAVqIgopAwAiC3wgC0IBhkL+////H4MgCUL/////D4N+fCILIAaFQiiJIgYgB3wgBkL/////D4MgB0IBhkL+////H4N+fCIHIAmFQjCJIgkgBUGIAmoiDCkDACINIAVBCGoiDikDACIPfCAPQgGGQv7///8fgyANQv////8Pg358Ig8gBUGIBmoiECkDAIVCIIkiESAFQYgEaiISKQMAIhN8IBNCAYZC/v///x+DIBFC/////w+DfnwiEyANhUIoiSINIA98IA1C/////w+DIA9CAYZC/v///x+DfnwiDyARhUIwiSIRIBN8IBFC/////w+DIBNCAYZC/v///x+DfnwiEyANhUIBiSINIAVBgAJqIhQpAwAiFSAFKQMAIhZ8IBZCAYZC/v///x+DIBVC/////w+DfnwiFiAFQYAGaiIXKQMAhUIgiSIYIAVBgARqIhkpAwAiGnwgGkIBhkL+////H4MgGEL/////D4N+fCIaIBWFQiiJIhUgFnwgFUL/////D4MgFkIBhkL+////H4N+fCIWfCANQv////8PgyAWQgGGQv7///8fg358IhuFQiCJIhwgBUGAA2oiHSkDACIeIAVBgAFqIh8pAwAiIHwgIEIBhkL+////H4MgHkL/////D4N+fCIgIAVBgAdqIiEpAwCFQiCJIiIgBUGABWoiBSkDACIjfCAjQgGGQv7///8fgyAiQv////8Pg358IiMgHoVCKIkiHiAgfCAeQv////8PgyAgQgGGQv7///8fg358IiAgIoVCMIkiIiAjfCAiQv////8PgyAjQgGGQv7///8fg358IiN8IBxC/////w+DICNCAYZC/v///x+DfnwiJCANhUIoiSINIBt8IA1C/////w+DIBtCAYZC/v///x+DfnwiGzcDACAIIBsgHIVCMIkiGzcDACAFIBsgJHwgG0L/////D4MgJEIBhkL+////H4N+fCIbNwMAIAwgGyANhUIBiTcDACAXIAkgC3wgCUL/////D4MgC0IBhkL+////H4N+fCIJICMgHoVCAYkiCyAPfCALQv////8PgyAPQgGGQv7///8fg358Ig0gFiAYhUIwiSIPhUIgiSIWfCAJQgGGQv7///8fgyAWQv////8Pg358IhggC4VCKIkiCyANfCALQv////8PgyANQgGGQv7///8fg358IhsgFoVCMIkiDTcDACAOIBs3AwAgCiANIBh8IA1C/////w+DIBhCAYZC/v///x+DfnwiDTcDACAdIA0gC4VCAYk3AwAgECAJIAaFQgGJIgYgIHwgBkL/////D4MgIEIBhkL+////H4N+fCIJIBGFQiCJIgsgDyAafCAPQv////8PgyAaQgGGQv7///8fg358Ig18IAtC/////w+DIA1CAYZC/v///x+DfnwiDyAGhUIoiSIGIAl8IAZC/////w+DIAlCAYZC/v///x+DfnwiESALhUIwiSIJNwMAIB8gETcDACAZIAkgD3wgCUL/////D4MgD0IBhkL+////H4N+fCIJNwMAIAEgCSAGhUIBiTcDACAhIAcgDSAVhUIBiSIGfCAHQgGGQv7///8fgyAGQv////8Pg358IgcgIoVCIIkiCSATfCAJQv////8PgyATQgGGQv7///8fg358IgsgBoVCKIkiBiAHfCAGQv////8PgyAHQgGGQv7///8fg358Ig0gCYVCMIkiBzcDACAAIA03AwAgEiAHIAt8IAdC/////w+DIAtCAYZC/v///x+DfnwiBzcDACAUIAcgBoVCAYk3AwAgA0EQaiIDQYABRw0AC0GAeCEFA0AgAiAFaiIDQYAIaiAEQYAIaiAFaiIBQYAIaikDACAEIAVqIgBBgAhqKQMAhTcDACADQYgIaiABQYgIaikDACAAQYgIaikDAIU3AwAgBUEQaiIFDQALIARBgBBqJICAgIAACwvIAQEAQYAIC8ABAAECAwQFBgcICQoLDA0ODw4KBAgJDw0GAQwAAgsHBQMLCAwABQIPDQoOAwYHAQkEBwkDAQ0MCw4CBgUKBAAPCAkABQcCBAoPDgELDAYIAw0CDAYKAAsIAwQNBwUPDgEJDAUBDw4NBAoABwYDCQIICw0LBw4MAQMJBQAPBAgGAgoGDw4JCwMACAwCDQcBBAoFCgIIBAcGAQUPCwkOAwwNAAABAgMEBQYHCAkKCwwNDg8OCgQICQ8NBgEMAAILBwUD';
let argon2WasmModule = null;
let argon2WasmInst = null; // one instance, reused during a burst and released after 10 s idle
let argon2WasmTimer = null;
let argon2SelfTestP = null; // 'wasm' | 'js' (decided once by the self-test)
let argon2Queue = Promise.resolve(); // one derivation at a time (64 MiB each)

async function argon2WasmInstance() {
  if (!argon2WasmModule) {
    const mod = await WebAssembly.compile(b64ToU8(ARGON2_WASM_B64));
    // only pure computation: no imports at all (no access to anything outside its own memory)
    if (WebAssembly.Module.imports(mod).length) throw new Error('the Argon2 module has imports');
    argon2WasmModule = mod;
  }
  if (!argon2WasmInst) {
    const inst = await WebAssembly.instantiate(argon2WasmModule, {});
    // [0, __heap_base) holds the BLAKE2b tables and the stack: a pristine copy is restored after
    // every derivation (this wipes the stack without destroying the tables)
    const base = inst.exports.__heap_base.value;
    argon2WasmInst = { ex: inst.exports, pristine: new Uint8Array(inst.exports.memory.buffer).slice(0, base) };
  }
  if (argon2WasmTimer) clearTimeout(argon2WasmTimer);
  argon2WasmTimer = setTimeout(() => { argon2WasmInst = null; argon2WasmTimer = null; }, 10000);
  return argon2WasmInst;
}

function b64ToU8(s) {
  const bin = atob(s);
  const u = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) u[i] = bin.charCodeAt(i);
  return u;
}

function argon2LaneBlocks(m, p) {
  const mp = Math.max(m, 8 * p);
  return Math.floor(mp / (4 * p)) * 4 * p;
}

// Releases the WebAssembly instance now (the next derivation creates a fresh one).
function argon2Release() {
  if (argon2WasmTimer) clearTimeout(argon2WasmTimer);
  argon2WasmTimer = null;
  argon2WasmInst = null;
}

async function argon2idWasm(o) {
  const st = await argon2WasmInstance();
  const ex = st.ex;
  const mem = ex.memory;
  const al = (x, a) => Math.ceil(x / a) * a;
  const key = o.key || new Uint8Array(0);
  const ad = o.ad || new Uint8Array(0);
  const pwdOff = al(ex.__heap_base.value, 16);
  const saltOff = pwdOff + o.pwd.length;
  const keyOff = saltOff + o.salt.length;
  const adOff = keyOff + key.length;
  const outOff = al(adOff + ad.length, 8);
  const memOff = al(outOff + o.outLen, 1024);
  const need = memOff + argon2LaneBlocks(o.m, o.p) * 1024;
  if (mem.buffer.byteLength < need) mem.grow(Math.ceil((need - mem.buffer.byteLength) / 65536));
  try {
    const u8 = new Uint8Array(mem.buffer);
    u8.set(o.pwd, pwdOff);
    u8.set(o.salt, saltOff);
    u8.set(key, keyOff);
    u8.set(ad, adOff);
    const rc = ex.argon2id_hash(o.t, o.m, o.p, pwdOff, o.pwd.length, saltOff, o.salt.length,
      keyOff, key.length, adOff, ad.length, outOff, o.outLen, memOff);
    if (rc !== 0) throw new Error('Argon2 error ' + rc);
    return new Uint8Array(mem.buffer).slice(outOff, outOff + o.outLen);
  } finally {
    const u8 = new Uint8Array(mem.buffer);
    u8.set(st.pristine, 0); // tables back to their initial state, stack wiped
    u8.fill(0, st.pristine.length); // the password, the output and every memory block are wiped
  }
}

// ---- Plain JavaScript fallback (64-bit words as pairs of 32-bit words: lo, hi) ----
const A2_IV = new Uint32Array([
  0xf3bcc908, 0x6a09e667, 0x84caa73b, 0xbb67ae85, 0xfe94f82b, 0x3c6ef372, 0x5f1d36f1, 0xa54ff53a,
  0xade682d1, 0x510e527f, 0x2b3e6c1f, 0x9b05688c, 0xfb41bd6b, 0x1f83d9ab, 0x137e2179, 0x5be0cd19,
]);
const A2_SIGMA = [
  0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3,
  11, 8, 12, 0, 5, 2, 15, 13, 10, 14, 3, 6, 7, 1, 9, 4, 7, 9, 3, 1, 13, 12, 11, 14, 2, 6, 5, 10, 4, 0, 15, 8,
  9, 0, 5, 7, 2, 4, 10, 15, 14, 1, 11, 12, 6, 8, 3, 13, 2, 12, 6, 10, 0, 11, 8, 3, 4, 13, 7, 5, 15, 14, 1, 9,
  12, 5, 1, 15, 14, 13, 4, 10, 0, 7, 6, 3, 9, 2, 8, 11, 13, 11, 7, 14, 12, 1, 3, 9, 5, 0, 15, 4, 8, 6, 2, 10,
  6, 15, 14, 9, 11, 3, 0, 8, 12, 2, 13, 7, 1, 4, 10, 5, 10, 2, 8, 4, 7, 6, 1, 5, 15, 11, 9, 14, 3, 12, 13, 0,
  0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3,
];

function b2Js(outlen) {
  const h = new Uint32Array(A2_IV);
  h[0] ^= 0x01010000 ^ outlen;
  return { h, t: 0, buf: new Uint8Array(128), n: 0, outlen, v: new Uint32Array(32), m: new Uint32Array(32) };
}
function b2JsCompress(st, last) {
  const { h, v, m, buf } = st;
  for (let i = 0; i < 32; i++) m[i] = buf[4 * i] | (buf[4 * i + 1] << 8) | (buf[4 * i + 2] << 16) | (buf[4 * i + 3] << 24);
  for (let i = 0; i < 16; i++) { v[i] = h[i]; v[i + 16] = A2_IV[i]; }
  v[24] ^= st.t >>> 0;
  v[25] ^= Math.floor(st.t / 4294967296);
  if (last) { v[28] = ~v[28]; v[29] = ~v[29]; }
  const add = (a, b) => { const lo = v[a] + v[b]; v[a + 1] = v[a + 1] + v[b + 1] + (lo >= 4294967296 ? 1 : 0); v[a] = lo; };
  const addm = (a, k) => { const lo = v[a] + m[k]; v[a + 1] = v[a + 1] + m[k + 1] + (lo >= 4294967296 ? 1 : 0); v[a] = lo; };
  const G = (a, b, c, d, x, y) => {
    add(a, b); addm(a, x);
    let l = v[d] ^ v[a], hh = v[d + 1] ^ v[a + 1]; v[d] = hh; v[d + 1] = l;
    add(c, d);
    l = v[b] ^ v[c]; hh = v[b + 1] ^ v[c + 1]; v[b] = (l >>> 24) | (hh << 8); v[b + 1] = (hh >>> 24) | (l << 8);
    add(a, b); addm(a, y);
    l = v[d] ^ v[a]; hh = v[d + 1] ^ v[a + 1]; v[d] = (l >>> 16) | (hh << 16); v[d + 1] = (hh >>> 16) | (l << 16);
    add(c, d);
    l = v[b] ^ v[c]; hh = v[b + 1] ^ v[c + 1]; v[b] = (l << 1) | (hh >>> 31); v[b + 1] = (hh << 1) | (l >>> 31);
  };
  for (let r = 0; r < 12; r++) {
    const s = r * 16;
    G(0, 8, 16, 24, A2_SIGMA[s] * 2, A2_SIGMA[s + 1] * 2);
    G(2, 10, 18, 26, A2_SIGMA[s + 2] * 2, A2_SIGMA[s + 3] * 2);
    G(4, 12, 20, 28, A2_SIGMA[s + 4] * 2, A2_SIGMA[s + 5] * 2);
    G(6, 14, 22, 30, A2_SIGMA[s + 6] * 2, A2_SIGMA[s + 7] * 2);
    G(0, 10, 20, 30, A2_SIGMA[s + 8] * 2, A2_SIGMA[s + 9] * 2);
    G(2, 12, 22, 24, A2_SIGMA[s + 10] * 2, A2_SIGMA[s + 11] * 2);
    G(4, 14, 16, 26, A2_SIGMA[s + 12] * 2, A2_SIGMA[s + 13] * 2);
    G(6, 8, 18, 28, A2_SIGMA[s + 14] * 2, A2_SIGMA[s + 15] * 2);
  }
  for (let i = 0; i < 16; i++) h[i] ^= v[i] ^ v[i + 16];
}
function b2JsUpdate(st, data) {
  for (let i = 0; i < data.length; i++) {
    if (st.n === 128) { st.t += 128; b2JsCompress(st, false); st.n = 0; }
    st.buf[st.n++] = data[i];
  }
}
function b2JsFinal(st) {
  st.t += st.n;
  st.buf.fill(0, st.n);
  b2JsCompress(st, true);
  const out = new Uint8Array(st.outlen);
  for (let i = 0; i < st.outlen; i++) out[i] = st.h[i >> 2] >>> (8 * (i & 3));
  st.h.fill(0); st.buf.fill(0); st.v.fill(0); st.m.fill(0);
  return out;
}
function le32(n) { return new Uint8Array([n & 255, (n >>> 8) & 255, (n >>> 16) & 255, (n >>> 24) & 255]); }
function b2JsHash(outlen, ...parts) {
  const st = b2Js(outlen);
  for (const p of parts) b2JsUpdate(st, p);
  return b2JsFinal(st);
}
function hprimeJs(outlen, input) {
  if (outlen <= 64) return b2JsHash(outlen, le32(outlen), input);
  const out = new Uint8Array(outlen);
  let V = b2JsHash(64, le32(outlen), input);
  out.set(V.subarray(0, 32), 0);
  let pos = 32;
  let rem = outlen - 32;
  while (rem > 64) { V = b2JsHash(64, V); out.set(V.subarray(0, 32), pos); pos += 32; rem -= 32; }
  out.set(b2JsHash(rem, V), pos);
  return out;
}

// high 32 bits of the 64-bit product of two 32-bit numbers (exact)
function mulHi32(a, b) {
  const p = a * b;
  let hi = Math.floor(p / 4294967296);
  const lo = Math.imul(a, b) >>> 0;
  const apx = p - hi * 4294967296;
  if (apx - lo > 2147483648) hi++;
  else if (lo - apx > 2147483648) hi--;
  return hi >>> 0;
}

function a2BlaMka(R, a, b) {
  const al = R[a], bl = R[b];
  const ph = mulHi32(al, bl);
  const pl = Math.imul(al, bl) >>> 0;
  const ql = (pl << 1) >>> 0;
  const qh = ((ph << 1) | (pl >>> 31)) >>> 0;
  const s1 = al + bl;
  const c1 = s1 >= 4294967296 ? 1 : 0;
  const s2 = (s1 >>> 0) + ql;
  const c2 = s2 >= 4294967296 ? 1 : 0;
  R[a + 1] = R[a + 1] + R[b + 1] + qh + c1 + c2;
  R[a] = s2;
}
function a2GB(R, a, b, c, d) {
  let l, h;
  a2BlaMka(R, a, b);
  l = R[d] ^ R[a]; h = R[d + 1] ^ R[a + 1]; R[d] = h; R[d + 1] = l;
  a2BlaMka(R, c, d);
  l = R[b] ^ R[c]; h = R[b + 1] ^ R[c + 1]; R[b] = (l >>> 24) | (h << 8); R[b + 1] = (h >>> 24) | (l << 8);
  a2BlaMka(R, a, b);
  l = R[d] ^ R[a]; h = R[d + 1] ^ R[a + 1]; R[d] = (l >>> 16) | (h << 16); R[d + 1] = (h >>> 16) | (l << 16);
  a2BlaMka(R, c, d);
  l = R[b] ^ R[c]; h = R[b + 1] ^ R[c + 1]; R[b] = (l << 1) | (h >>> 31); R[b + 1] = (h << 1) | (l >>> 31);
}
// word offsets (lo index) of the 16 64-bit values of each P call: 8 rows, then 8 columns
const A2_P_IDX = (() => {
  const out = [];
  for (let i = 0; i < 8; i++) { const o = []; for (let k = 0; k < 16; k++) o.push(2 * (16 * i + k)); out.push(o); }
  for (let i = 0; i < 8; i++) {
    const o = [];
    for (let k = 0; k < 8; k++) { o.push(2 * (2 * i + 16 * k)); o.push(2 * (2 * i + 16 * k + 1)); }
    out.push(o);
  }
  return out;
})();
function a2Fill(mem, prev, ref, next, withXor, R, T) { // offsets in 32-bit words
  for (let i = 0; i < 256; i++) { const x = mem[ref + i] ^ mem[prev + i]; R[i] = x; T[i] = withXor ? x ^ mem[next + i] : x; }
  for (const o of A2_P_IDX) {
    a2GB(R, o[0], o[4], o[8], o[12]); a2GB(R, o[1], o[5], o[9], o[13]);
    a2GB(R, o[2], o[6], o[10], o[14]); a2GB(R, o[3], o[7], o[11], o[15]);
    a2GB(R, o[0], o[5], o[10], o[15]); a2GB(R, o[1], o[6], o[11], o[12]);
    a2GB(R, o[2], o[7], o[8], o[13]); a2GB(R, o[3], o[4], o[9], o[14]);
  }
  for (let i = 0; i < 256; i++) mem[next + i] = T[i] ^ R[i];
}

async function argon2idJs(o) {
  const { t, m, p, outLen } = o;
  const key = o.key || new Uint8Array(0);
  const ad = o.ad || new Uint8Array(0);
  if (p < 1 || t < 1 || outLen < 4 || o.salt.length < 8) throw new Error('Argon2: invalid parameters');
  const mp = argon2LaneBlocks(m, p);
  const seg = mp / (4 * p);
  const lane = seg * 4;
  const H0 = new Uint8Array(72);
  H0.set(b2JsHash(64, le32(p), le32(outLen), le32(m), le32(t), le32(0x13), le32(2),
    le32(o.pwd.length), o.pwd, le32(o.salt.length), o.salt, le32(key.length), key, le32(ad.length), ad), 0);
  const mem = new Uint32Array(mp * 256);
  const memU8 = new Uint8Array(mem.buffer);
  for (let l = 0; l < p; l++) {
    H0.set(le32(0), 64); H0.set(le32(l), 68);
    memU8.set(hprimeJs(1024, H0), (l * lane) * 1024);
    H0.set(le32(1), 64);
    memU8.set(hprimeJs(1024, H0), (l * lane + 1) * 1024);
  }
  H0.fill(0);
  // scratch: R, T, zero, input, address blocks
  const R = new Uint32Array(256), T = new Uint32Array(256);
  const scratch = new Uint32Array(256 * 3);
  const ZERO = 0, INPUT = 256, ADDR = 512; // offsets in `scratch`
  const nextAddr = () => {
    scratch[INPUT + 12]++;
    a2Fill(scratch, ZERO, INPUT, ADDR, false, R, T);
    a2Fill(scratch, ZERO, ADDR, ADDR, false, R, T);
  };
  let yieldAt = Date.now() + 50;
  for (let r = 0; r < t; r++) {
    for (let s = 0; s < 4; s++) {
      for (let l = 0; l < p; l++) {
        const di = r === 0 && s < 2;
        if (di) {
          scratch.fill(0);
          scratch[INPUT] = r; scratch[INPUT + 2] = l; scratch[INPUT + 4] = s;
          scratch[INPUT + 6] = mp; scratch[INPUT + 8] = t; scratch[INPUT + 10] = 2;
        }
        let start = 0;
        if (r === 0 && s === 0) { start = 2; if (di) nextAddr(); }
        let cur = l * lane + s * seg + start;
        let prev = cur % lane === 0 ? cur + lane - 1 : cur - 1;
        for (let i = start; i < seg; i++, cur++, prev++) {
          if (cur % lane === 1) prev = cur - 1;
          let prLo, prHi;
          if (di) {
            if (i % 128 === 0) nextAddr();
            prLo = scratch[ADDR + 2 * (i % 128)]; prHi = scratch[ADDR + 2 * (i % 128) + 1];
          } else {
            prLo = mem[prev * 256]; prHi = mem[prev * 256 + 1];
          }
          let refl = prHi % p;
          if (r === 0 && s === 0) refl = l;
          const same = refl === l;
          let area;
          if (r === 0) {
            if (s === 0) area = i - 1;
            else if (same) area = s * seg + i - 1;
            else area = s * seg + (i === 0 ? -1 : 0);
          } else if (same) area = lane - seg + i - 1;
          else area = lane - seg + (i === 0 ? -1 : 0);
          const x = mulHi32(prLo, prLo);
          const rel = area - 1 - mulHi32(area, x);
          const startPos = r !== 0 ? (s === 3 ? 0 : (s + 1) * seg) : 0;
          const refi = (startPos + rel) % lane;
          a2Fill(mem, prev * 256, (lane * refl + refi) * 256, cur * 256, r !== 0, R, T);
          if (Date.now() > yieldAt) { await new Promise((res) => setTimeout(res, 0)); yieldAt = Date.now() + 50; }
        }
      }
    }
  }
  const C = new Uint32Array(256);
  for (let i = 0; i < 256; i++) C[i] = mem[(lane - 1) * 256 + i];
  for (let l = 1; l < p; l++) for (let i = 0; i < 256; i++) C[i] ^= mem[(l * lane + lane - 1) * 256 + i];
  const tag = hprimeJs(outLen, new Uint8Array(C.buffer));
  mem.fill(0); C.fill(0); R.fill(0); T.fill(0); scratch.fill(0);
  return tag;
}

// RFC 9106 §5.3 test vector (Argon2id, v=0x13, t=3, m=32 KiB, p=4, secret and associated data)
const A2_TEST = {
  pwd: new Uint8Array(32).fill(1), salt: new Uint8Array(16).fill(2), key: new Uint8Array(8).fill(3),
  ad: new Uint8Array(12).fill(4), t: 3, m: 32, p: 4, outLen: 32,
  tag: '0d640df58d78766c08c037a34a8b53c9d01ef0452d75b65eb52520e96b01e659',
};
function a2Hex(u) { let s = ''; for (const b of u) s += b.toString(16).padStart(2, '0'); return s; }

// Picks the implementation once: WebAssembly if it passes the RFC vector, otherwise plain JavaScript.
function argon2SelfTest() {
  if (!argon2SelfTestP) {
    argon2SelfTestP = (async () => {
      try {
        if (typeof WebAssembly === 'object' && a2Hex(await argon2idWasm(A2_TEST)) === A2_TEST.tag) return 'wasm';
      } catch (e) {
        console.warn('[Vault Lock] Argon2 WebAssembly not available, using JavaScript', e);
      }
      if (a2Hex(await argon2idJs(A2_TEST)) !== A2_TEST.tag) throw new Error('Argon2 self-test failed on this device');
      return 'js';
    })();
    argon2SelfTestP.catch(() => { argon2SelfTestP = null; }); // retried next time
  }
  return argon2SelfTestP;
}

async function argon2id(o) {
  const impl = await argon2SelfTest();
  const run = () => (impl === 'wasm' ? argon2idWasm(o) : argon2idJs(o));
  const r = argon2Queue.then(run, run);
  argon2Queue = r.catch(() => {});
  return r;
}

// ---------------------------------------------------------------------------
// IndexedDB (mobile): a non-extractable Web Crypto key, stored as a CryptoKey object. On Apple devices
// WebKit stores such keys encrypted with a key of the app kept in the system keychain (not synced), so a
// copy of the app's data alone does not open them.
// ---------------------------------------------------------------------------
function idbOpen() {
  return new Promise((resolve, reject) => {
    if (typeof indexedDB === 'undefined' || !indexedDB) { reject(new Error('IndexedDB not available')); return; }
    const r = indexedDB.open(IDB_NAME, 1);
    r.onupgradeneeded = () => {
      if (!r.result.objectStoreNames.contains('keys')) r.result.createObjectStore('keys');
    };
    r.onsuccess = () => resolve(r.result);
    r.onerror = () => reject(r.error || new Error('IndexedDB error'));
  });
}

async function idbRun(mode, fn) {
  const db = await idbOpen();
  try {
    return await new Promise((resolve, reject) => {
      const tx = db.transaction('keys', mode);
      const req = fn(tx.objectStore('keys'));
      let out;
      if (req) req.onsuccess = () => { out = req.result; };
      tx.oncomplete = () => resolve(out);
      tx.onerror = () => reject(tx.error || new Error('IndexedDB error'));
      tx.onabort = () => reject(tx.error || new Error('IndexedDB transaction aborted'));
    });
  } finally {
    db.close();
  }
}

// ---------------------------------------------------------------------------
// File access: Node on desktop (atomic writes, synchronous emergency mode)
// and the Obsidian API on mobile.
// ---------------------------------------------------------------------------
class NodeFS {
  constructor(base) {
    this.base = base;
    this.isNode = true;
  }

  abs(rel) {
    return nodePath.join(this.base, ...rel.split('/'));
  }

  async list(skip) {
    const files = [];
    const temps = [];
    const walk = async (rel) => {
      let ents;
      try {
        ents = await fs.promises.readdir(rel ? this.abs(rel) : this.base, { withFileTypes: true });
      } catch (_) {
        return;
      }
      for (const e of ents) {
        if (!rel && skip.has(e.name)) continue;
        const r = rel ? rel + '/' + e.name : e.name;
        if (e.isDirectory()) await walk(r);
        else if (e.isFile()) (e.name.endsWith(TMP_EXT) ? temps : files).push(r);
      }
    };
    await walk('');
    return { files, temps };
  }

  listSync(skip) {
    const files = [];
    const walk = (rel) => {
      let ents;
      try {
        ents = fs.readdirSync(rel ? this.abs(rel) : this.base, { withFileTypes: true });
      } catch (_) {
        return;
      }
      for (const e of ents) {
        if (!rel && skip.has(e.name)) continue;
        const r = rel ? rel + '/' + e.name : e.name;
        if (e.isDirectory()) walk(r);
        else if (e.isFile() && !e.name.endsWith(TMP_EXT)) files.push(r);
      }
    };
    walk('');
    return files;
  }

  async read(rel) {
    return new Uint8Array(await fs.promises.readFile(this.abs(rel)));
  }

  readSync(rel) {
    return new Uint8Array(fs.readFileSync(this.abs(rel)));
  }

  async stat(rel) {
    try {
      const st = await fs.promises.stat(this.abs(rel));
      return { mtime: st.mtimeMs, size: st.size, ctime: st.birthtimeMs > 0 ? st.birthtimeMs : 0 };
    } catch (_) {
      return null;
    }
  }

  async readHead(rel, n) {
    const fh = await fs.promises.open(this.abs(rel), 'r');
    try {
      const b = new Uint8Array(n);
      const { bytesRead } = await fh.read(b, 0, n, 0);
      return b.subarray(0, bytesRead);
    } finally {
      await fh.close();
    }
  }

  async exists(rel) {
    try {
      await fs.promises.access(this.abs(rel));
      return true;
    } catch (_) {
      return false;
    }
  }

  // Safe write (temporary file + rename). With keepTimes the file gets its original
  // modification date back (Windows also keeps the creation date when replacing it).
  async write(rel, data, keepTimes, ctime) { // ctime: cannot be set here (Node does not change the creation date)
    const abs = this.abs(rel);
    await fs.promises.mkdir(nodePath.dirname(abs), { recursive: true });
    let st = null;
    if (keepTimes === true) {
      try { st = await fs.promises.stat(abs); } catch (_) { st = null; }
    }
    const tmp = abs + TMP_EXT;
    await fs.promises.writeFile(tmp, data);
    for (let i = 0; ; i++) {
      try {
        await fs.promises.rename(tmp, abs);
        break;
      } catch (e) {
        if (i >= 5) {
          try { await fs.promises.unlink(tmp); } catch (_) { /* ignore */ }
          throw e;
        }
        await sleep(100 * (i + 1));
      }
    }
    if (typeof keepTimes === 'number') {
      try { await fs.promises.utimes(abs, new Date(), new Date(keepTimes)); } catch (_) { /* ignore */ }
    } else if (st) {
      try { await fs.promises.utimes(abs, st.atime, st.mtime); } catch (_) { /* ignore */ }
    }
  }

  // Changes only the modification date, without rewriting the file.
  async setMtime(rel, ms, ctime) { // eslint-disable-line no-unused-vars
    try {
      await fs.promises.utimes(this.abs(rel), new Date(), new Date(ms));
      return true;
    } catch (_) {
      return false;
    }
  }

  writeSync(rel, data, keepTimes) { // keepTimes: true = keep the file's date, a number = this date
    const abs = this.abs(rel);
    let st = null;
    if (keepTimes === true) {
      try { st = fs.statSync(abs); } catch (_) { st = null; }
    }
    fs.mkdirSync(nodePath.dirname(abs), { recursive: true });
    const tmp = abs + TMP_EXT;
    fs.writeFileSync(tmp, data);
    for (let i = 0; ; i++) {
      try {
        fs.renameSync(tmp, abs);
        break;
      } catch (e) {
        if (i >= 5) {
          try { fs.unlinkSync(tmp); } catch (_) { /* ignore */ }
          throw e;
        }
        const until = Date.now() + 100;
        while (Date.now() < until) { /* wait */ }
      }
    }
    if (typeof keepTimes === 'number') {
      try { fs.utimesSync(abs, new Date(), new Date(keepTimes)); } catch (_) { /* ignore */ }
    } else if (st) {
      try { fs.utimesSync(abs, st.atime, st.mtime); } catch (_) { /* ignore */ }
    }
  }

  async remove(rel) {
    try {
      await fs.promises.unlink(this.abs(rel));
    } catch (e) {
      if (e.code !== 'ENOENT') throw e;
    }
  }

  async rename(a, b) {
    await fs.promises.mkdir(nodePath.dirname(this.abs(b)), { recursive: true });
    await fs.promises.rename(this.abs(a), this.abs(b));
  }

  async removeDir(rel) {
    await fs.promises.rm(this.abs(rel), { recursive: true, force: true });
  }

  async rmdirIfEmpty(rel) {
    try {
      await fs.promises.rmdir(this.abs(rel)); // fails if it is not empty
      return true;
    } catch (_) {
      return false;
    }
  }
}

class AdapterFS {
  constructor(adapter) {
    this.a = adapter;
    this.isNode = false;
  }

  async list(skip) {
    const files = [];
    const temps = [];
    const listDir = async (dir) => {
      if (dir) return this.a.list(dir);
      try {
        return await this.a.list('');
      } catch (_) {
        return this.a.list('/');
      }
    };
    const walk = async (dir) => {
      let r;
      try { r = await listDir(dir); } catch (_) { return; }
      for (const f of r.files || []) {
        const rel = f.replace(/^\/+/, '');
        (rel.endsWith(TMP_EXT) ? temps : files).push(rel);
      }
      for (const d of r.folders || []) {
        const rel = d.replace(/^\/+/, '');
        if (!rel.includes('/') && skip.has(rel)) continue;
        await walk(rel);
      }
    };
    await walk('');
    return { files, temps };
  }

  async read(rel) {
    return new Uint8Array(await this.a.readBinary(rel));
  }

  async readHead(rel, n) {
    return (await this.read(rel)).subarray(0, n);
  }

  async stat(rel) {
    try {
      const st = await this.a.stat(rel);
      return st ? { mtime: st.mtime, size: st.size, ctime: st.ctime || 0 } : null;
    } catch (_) {
      return null;
    }
  }

  async exists(rel) {
    return this.a.exists(rel);
  }

  async mkdirp(dir) {
    if (!dir) return;
    const segs = dir.split('/');
    let cur = '';
    for (const s of segs) {
      cur = cur ? cur + '/' + s : s;
      if (!(await this.a.exists(cur))) await this.a.mkdir(cur);
    }
  }

  async write(rel, data, keepTimes, ctime) {
    const i = rel.lastIndexOf('/');
    if (i > 0) await this.mkdirp(rel.slice(0, i));
    let opts;
    if (keepTimes || ctime > 0) {
      let st = null;
      try { st = await this.a.stat(rel); } catch (_) { st = null; }
      if (typeof keepTimes === 'number') {
        opts = { mtime: keepTimes, ctime: st && st.ctime ? Math.min(st.ctime, keepTimes) : keepTimes };
      } else if (keepTimes && st) {
        opts = { mtime: st.mtime, ctime: st.ctime };
      } else {
        opts = {};
      }
      if (ctime > 0) opts.ctime = opts.mtime ? Math.min(ctime, opts.mtime) : ctime;
    }
    await this.a.writeBinary(rel, toAB(data), opts);
  }

  // Here the date can only be changed by rewriting the file (same content).
  async setMtime(rel, ms, ctime) {
    try {
      await this.write(rel, await this.read(rel), ms, ctime);
      const st = await this.stat(rel);
      return !!st && Math.abs(st.mtime - ms) <= MTIME_TOL;
    } catch (_) {
      return false;
    }
  }

  async remove(rel) {
    if (await this.a.exists(rel)) await this.a.remove(rel);
  }

  async rename(a, b) {
    const i = b.lastIndexOf('/');
    if (i > 0) await this.mkdirp(b.slice(0, i));
    await this.a.rename(a, b);
  }

  async removeDir(rel) {
    if (await this.a.exists(rel)) await this.a.rmdir(rel, true);
  }

  async rmdirIfEmpty(rel) {
    try {
      const l = await this.a.list(rel);
      if ((l.files || []).length || (l.folders || []).length) return false;
      await this.a.rmdir(rel, false);
      return true;
    } catch (_) {
      return false;
    }
  }
}

// ---------------------------------------------------------------------------
// Close guard (runs in Electron's MAIN PROCESS).
// Obsidian destroys the window 3 s after the X is clicked unless something
// cancels the 'close' event from the main process. This listener cancels it
// synchronously while the vault is unlocked, tells the plugin to encrypt and
// sync, and closes the window once the plugin is done. It always "fails open":
// if the plugin does not answer within 120 s, the window closes anyway.
// ---------------------------------------------------------------------------
const GUARD_SRC = `(function (win) {
  var g = { hold: false, busy: false, notify: null, timer: null };
  function closeNow() { setImmediate(function () { try { win.close(); } catch (_) {} }); }
  function onClose(e) {
    if (!g.hold) return;
    try { if (win.webContents.isCrashed && win.webContents.isCrashed()) return; } catch (_) {}
    e.preventDefault();
    if (g.busy) return;
    g.busy = true;
    g.timer = setTimeout(function () { g.hold = false; g.busy = false; closeNow(); }, 120000);
    try {
      if (!g.notify) throw new Error('no plugin');
      g.notify();
    } catch (_) {
      clearTimeout(g.timer); g.hold = false; g.busy = false; closeNow();
    }
  }
  function onGone() { g.hold = false; }
  win.on('close', onClose);
  try { win.webContents.on('render-process-gone', onGone); } catch (_) {}
  return {
    setHold: function (v) { g.hold = !!v; },
    setNotify: function (fn) { g.notify = fn; },
    isHolding: function () { return g.hold; },
    release: function () { clearTimeout(g.timer); g.hold = false; g.busy = false; closeNow(); },
    cancel: function () { clearTimeout(g.timer); g.busy = false; },
    dispose: function () {
      clearTimeout(g.timer); g.hold = false; g.notify = null;
      try { win.removeListener('close', onClose); } catch (_) {}
      try { win.webContents.removeListener('render-process-gone', onGone); } catch (_) {}
    }
  };
})`;

// ---------------------------------------------------------------------------
// Default settings (stored per device in data.json)
// ---------------------------------------------------------------------------
function defaultSettings() {
  return {
    salt: null,
    verifier: null,
    inactivityMinutes: 60, // encrypt on this device after X minutes of inactivity (0 = off)
    syncIdleMinutes: 10, // sync with GitHub after X minutes of inactivity (0 = off, minimum SYNC_IDLE_MIN)
    quickAccess: 'mobile', // 2.1.2: screen "Quick access / Sync and access" when opening: 'off' | 'mobile' | 'all'
    quickSyncMinutes: 10, // 2.1.2: after "Quick access", sync with GitHub X minutes later (in the background)
    askOnClose: false, // "Close Obsidian": ask what to do when the X is clicked
    uiOpen: {}, // settings sections left unfolded on this device
    ctimes: {}, // path -> oldest known creation date (createdTime() gives it to templates)
    keepTimes: true, // keep the real modification date (when encrypting, decrypting and syncing)
    conflictFreeFields: CONFLICT_FREE_DEFAULT, // 2.1.6: front matter fields that never cause a conflict (comma-separated)
    maxUploadMB: MAX_UPLOAD_MB, // 2.1.16: larger files are not uploaded to GitHub from this device (0 = no limit)
    conflictMode: 'merge', // 2.1.6: a note changed on two devices: 'merge' (automatically, if possible) | 'file' (conflict copy)
    lastOpenFiles: [],
    recentFirst: [], // 2.1.8: the most recently modified notes when encrypting: decrypted first on opening
    localEncrypt: false, // encrypt the notes on this device (off by default: plain .md files, like Obsidian)
    rememberKey: false, // remember the password on this device (only without local encryption)
    excludeEncrypt: [], // whole vault encrypted locally: folders not encrypted on this device
    encryptFolders: [], // with local encryption: only these folders (empty = the whole vault)
    privateLocal: [], // this device's private folders (inside the folders encrypted locally)
    privateVerifier: null, // { id, v }: checks the private folders' password with a single derivation
    localBackup: true, // keep an encrypted copy of each note encrypted on this device (BACKUP_DIR)
    backupShas: {}, // path -> git sha of the copy in BACKUP_DIR (it is rewritten only when it changes)
    savedLayout: null, // window layout saved when locking (per device)
    settingsSync: { // 2.1: copy of Obsidian's settings on GitHub (what this device uploads and applies)
      kinds: { options: true, plugins: true, appearance: true, layout: false },
      exclude: [], // paths inside the config folder that this device never uploads or applies
      notify: true, // tell when GitHub has settings this device has not applied
      seenSha: null, // the settings file list last uploaded or applied here
      notified: null, // the one already announced
      seq: 0, // highest version of the settings list seen here
      lastUp: null,
      lastDown: null,
    },
    github: {
      enabled: false,
      owner: '',
      repo: '',
      branch: 'main',
      tokenEnc: null,
      commitMessage: 'Encrypted backup {{date}}',
      syncOnLock: true,
      syncOnUnlock: true,
      syncedShas: {},
      lastCommit: null,
      lastSync: null,
      lastUp: null, // 2.1.7: last change on GitHub as this device knows it: { t, d: device id, seq, me } (status bar)
      excludeFolders: [], // before 1.15: folders not synced on this device (moved to the device rules once it has a name)
      deviceId: null, // this device in the devices table
      devices: {}, // devices table (also on GitHub, encrypted): id -> { name, notOn, notOnDone, onlyOn, removed, + times }
      notOnConfirmed: [], // "Not on this device" confirmed here: removed after the next complete sync
      onlyOnDone: [], // "Only on this device" already deleted from GitHub
      othersOnlyDone: [], // folders only on another device whose copies here are already in the trash
      allowedNew: [], // new folders of this device you said to upload (until they are on GitHub)
      heldNew: [], // new folders of this device waiting for your answer (not uploaded)
      heldBig: [], // 2.1.16: files of this device too large to upload: { p: path, s: size }
      remoteFolders: [], // first-level folders on GitHub at the last sync
      tableRows: [], // extra rows (subfolders) of the devices table
      privateFolders: [], // private folders (repository setting): kept encrypted on every device
      cfgT: 0, // date of the last change to those settings
      storage: null, // 2.1.4: the last "Storage usage" measurement (sizes on GitHub, by folder)
      repoFormat: REPO_FORMAT, // 2.0: these settings are for the format 3 repositories
      syncedRepo: null, // "owner/repo@branch" of the last sync (the sync history belongs to it)
      repoId: null, // id of the repository's history (in its file list)
      repoSeq: 0, // version of the file list seen in the last sync: GitHub never goes back from it
      manifestSha: null, // that file list exactly
      legacyRepo: null, // 1.x repository this device synced with: copied into the new one (2.0)
    },
  };
}

// ---------------------------------------------------------------------------
// Plugin
// ---------------------------------------------------------------------------
class VaultLockPlugin extends Plugin {
  get status() {
    return this._status;
  }

  // Every status change is passed on to the close guard: while the vault is
  // unlocked (or being encrypted) the X is held until encryption has finished.
  set status(v) {
    this._status = v;
    if (this.closeGuard) {
      try { this.closeGuard.setHold(v === 'unlocked' || v === 'locking'); } catch (_) { /* ignore */ }
    }
    this.updateLockRibbon();
  }

  async onload() {
    this.loadT0 = Date.now(); // 2.1.7: startup times in the log
    // 2.1.7: resolved when startup() (run once Obsidian has loaded the layout) has finished
    this.startupRun = new Promise((r) => { this.startupResolve = r; });
    this.earlyPrompt = false;
    this.keys = null;
    this.token = null;
    this.status = 'init'; // init | unconfigured | locked | unlocked | locking
    this.busy = false;
    this.syncing = false;
    this.overlay = null;
    this.overlaySubmit = null;
    this.busyText = null;
    this.askingKey = false;
    this.lastActivity = Date.now();
    this.changeSeq = 1; // changes in the vault (unknown at startup: dirty)
    this.syncedSeq = 0; // changeSeq when the last complete sync started
    this.selfWrites = new Map(); // path -> when the plugin itself wrote it
    this.syncIdleHandled = null;

    // Cover the window RIGHT NOW, before any await. Obsidian draws the vault (file names)
    // before loading plugins; this keeps that visible for as short a time as possible.
    // Diagnostics: had the CSS snippet already hidden the window when the plugin loads?
    this.coverAtLoad = null;
    try {
      const ac = typeof document !== 'undefined' && document.querySelector ? document.querySelector('.app-container') : null;
      if (ac) this.coverAtLoad = window.getComputedStyle(ac).visibility === 'hidden';
    } catch (_) { /* ignore */ }
    if (typeof document !== 'undefined') this.renderBusy('Vault Lock…');
    await this.loadSettings();
    if (!this.isConfigured()) this.removeOverlay(); // not set up: nothing to hide (it asks for nothing)

    const adapter = this.app.vault.adapter;
    if (fs && nodeCrypto && typeof adapter.getBasePath === 'function') {
      this.fsx = new NodeFS(adapter.getBasePath());
    } else {
      this.fsx = new AdapterFS(adapter);
    }
    this.isMobileLike = !this.fsx.isNode;
    // 2.1.7: the password is asked right away, while Obsidian is still loading the vault and the other plugins.
    // Until 2.1.6 the screen said "Vault Lock…" until Obsidian had finished (3–5 s): now you type meanwhile, and
    // decrypting begins once it has finished. Only when the startup will surely ask for the password.
    if (typeof document !== 'undefined' && this.earlyAskWanted()) {
      this.status = 'locked';
      this.earlyPrompt = true;
      this.renderUnlock();
    }
    // The plugin's own writes are recorded (with the size and date they leave), so the change Obsidian
    // reports for them does not count as a change to sync
    const fsx = this.fsx;
    const statOf = fsx.stat.bind(fsx);
    for (const m of ['write', 'setMtime']) {
      const orig = fsx[m];
      if (typeof orig !== 'function') continue;
      fsx[m] = async (rel, ...rest) => {
        this.noteSelfWrite(rel);
        const r = await orig.call(fsx, rel, ...rest);
        try { this.noteSelfStat(rel, await statOf(rel)); } catch (_) { /* ignore */ }
        return r;
      };
    }
    for (const m of ['writeSync', 'remove']) {
      const orig = fsx[m];
      if (typeof orig !== 'function') continue;
      fsx[m] = (rel, ...rest) => { this.noteSelfWrite(rel); return orig.call(fsx, rel, ...rest); };
    }
    if (typeof fsx.rename === 'function') {
      const orig = fsx.rename;
      fsx.rename = (a, b) => { this.noteSelfWrite(a); this.noteSelfWrite(b); return orig.call(fsx, a, b); };
    }

    this.settingTab = new VaultLockSettingTab(this.app, this);
    this.addSettingTab(this.settingTab);

    this.ribbons = [];
    if (this.isConfigured()) this.addRibbons();

    // 2.1.7: status bar: the last change on GitHub, when and from which device
    // 2.1.8: and to its left, while Obsidian loads the notes decrypted when opening, how far it has got
    if (!Platform.isMobile) {
      try {
        this.loadBarEl = this.addStatusBarItem();
        this.loadBarEl.addClass('vault-lock-loadstatus');
        this.loadBarEl.setAttribute('data-tooltip-position', 'top');
        this.loadBarEl.style.display = 'none';
      } catch (_) { this.loadBarEl = null; }
    }
    this.updateSyncBar();
    this.registerInterval(window.setInterval(() => this.updateSyncBar(), 60000)); // "today" / "yesterday" stay right

    this.addCommand({ id: 'encrypt-now', name: 'Encrypt on this device now', callback: () => this.encryptNow() });
    this.addCommand({ id: 'toggle-local', name: 'Encrypt or decrypt on this device (🔒 button)', callback: () => this.toggleLocalLock() });
    this.addCommand({
      id: 'open-private',
      name: 'Open the private folders (asks the password)',
      callback: () => (this.privateOpen ? new Notice('Vault Lock: the private folders are already open.') : this.askOpenPrivate()),
    });
    this.addCommand({
      id: 'restore-note',
      name: 'Restore the current note from GitHub (damaged encrypted note)',
      callback: () => {
        const f = this.app.workspace.getActiveFile();
        this.restoreNote(f && f.path);
      },
    });
    this.addCommand({ id: 'clean-conflicts', name: 'Remove identical conflict copies', callback: () => this.cleanConflictCopies() });
    this.addCommand({ id: 'sync-now', name: 'Sync with GitHub now', callback: () => this.syncNowWithNotice() });
    this.addCommand({ id: 'remove-empty-folders', name: 'Remove empty folders (shows them first)', callback: () => this.cleanEmptyFolders() });
    this.addCommand({ id: 'upload-settings', name: 'Upload Obsidian settings to GitHub', callback: () => this.uploadSettingsWithNotice() });
    this.addCommand({ id: 'download-settings', name: 'Download Obsidian settings from GitHub (shows the changes first)', callback: () => this.downloadSettingsWithPreview() });
    this.addCommand({ id: 'measure-kdf', name: 'Measure the key derivation (Argon2id) on this device', callback: () => this.measureKdf() });

    // Encrypted notes: a locked card in the editor and in reading view, never editable.
    if (typeof this.registerEditorExtension === 'function') this.registerEditorExtension(lockedEditorExtension(this));
    if (typeof this.registerMarkdownPostProcessor === 'function') {
      this.registerMarkdownPostProcessor((el, ctx) => this.lockedPreview(el, ctx));
    }

    // ---- Closing Obsidian (desktop), in three layers ----
    // 1) Main-process guard: holds the X, encrypts + syncs, then closes.
    this.closeGuard = null;
    this.guardError = null;
    this.emergencyDone = false;
    if (this.fsx.isNode) {
      this.trimLog();
      this.installCloseGuard();
    }

    // 2) Obsidian's 'quit' event: immediate SYNCHRONOUS encryption (there is no
    //    room for long async work: Obsidian destroys the window after 3 s) and,
    //    if there is time, a GitHub sync.
    this.registerEvent(
      this.app.vault.on('rename', (f, oldPath) => {
        this.markChanged(f);
        const rv = this.revertingRename;
        if (rv && f && rv.to === f.path && rv.from === oldPath && Date.now() - rv.t < 10000) {
          this.revertingRename = null; // the plugin undoing a name: neither checked nor followed
        } else if (!this.guardFolderName(f, oldPath)) {
          this.followRename(f, oldPath);
        }
        this.onVaultRename(f, oldPath);
        this.moveBackups(oldPath, f && f.path);
      })
    );
    this.registerEvent(this.app.vault.on('delete', (f) => { this.markChanged(f); this.onVaultDelete(f); }));
    this.registerEvent(this.app.vault.on('modify', (f) => { this.markChanged(f); this.onVaultModify(f); this.onPrivateChange(f); }));
    this.registerEvent(this.app.workspace.on('file-open', (f) => this.onFileOpen(f)));
    this.registerEvent(
      this.app.workspace.on('quit', (tasks) => {
        this.log(`quit event (status: ${this.status})`);
        this.quitting = true;
        const plan = this.defaultPlan();
        if (plan.sync && !this.isDirty()) plan.sync = false; // nothing changed since the last sync
        if (plan.encrypt && (this.status === 'unlocked' || this.status === 'locking')) this.emergencyLock('quit');
        if (!plan.encrypt) this.closingPlain = true;
        if (this.keys && (this.emergencyDone || this.closingPlain)) {
          tasks.add(async () => {
            try {
              if (plan.sync && this.settings.github.syncOnLock && this.canSync()) {
                const r = await this.syncToGitHub();
                this.log('sync on exit: ' + this.syncSummary(r));
              }
            } catch (e) {
              this.log('sync on exit failed: ' + e.message);
            } finally {
              this.forgetKeys();
            }
          });
        }
      })
    );

    // 3) beforeunload (capture phase, before Obsidian's own hook): synchronous
    //    emergency encryption if the window closes or reloads.
    if (this.fsx.isNode) {
      this.beforeUnloadHandler = () => {
        this.quitting = true;
        if (!this.defaultPlan().encrypt) { this.closingPlain = true; return; }
        if (this.status === 'unlocked' || this.status === 'locking') this.emergencyLock('beforeunload');
      };
      window.addEventListener('beforeunload', this.beforeUnloadHandler, true);
      this.register(() => window.removeEventListener('beforeunload', this.beforeUnloadHandler, true));
    }

    // Block keyboard shortcuts while the lock screen is visible
    this.keyBlocker = (e) => {
      if (!this.overlay) return;
      if (this.overlay.contains(e.target)) {
        e.stopPropagation();
        if (e.key === 'Enter' && this.overlaySubmit) {
          e.preventDefault();
          this.overlaySubmit();
        }
        return;
      }
      e.preventDefault();
      e.stopPropagation();
      const inp = this.overlay.querySelector('input');
      if (inp) inp.focus();
    };
    window.addEventListener('keydown', this.keyBlocker, true);
    this.register(() => window.removeEventListener('keydown', this.keyBlocker, true));

    // Activity and inactivity
    const touch = () => this.touch();
    ['mousemove', 'mousedown', 'keydown', 'wheel', 'touchstart', 'pointerdown'].forEach((ev) =>
      this.registerDomEvent(document, ev, touch, { passive: true })
    );
    this.registerDomEvent(window, 'focus', () => { this.checkInactivity(); this.touch(); });
    // Mobile: when returning to the app from the background, check the elapsed time
    this.registerDomEvent(document, 'visibilitychange', () => {
      if (document.visibilityState === 'visible') { this.checkInactivity(); this.touch(); }
    });
    this.registerInterval(window.setInterval(() => this.checkInactivity(), 15000));

    this.app.workspace.onLayoutReady(() => {
      // registered now: Obsidian fires 'create' for every file while loading the vault
      this.registerEvent(this.app.vault.on('create', (f) => {
        this.markChanged(f);
        this.guardFolderName(f, null);
        this.onPrivateChange(f);
        this.decryptRestored(f).catch((e) => this.log(`could not decrypt ${f && f.path}: ${e.message}`));
      }));
      this.startup();
    });
  }

  onunload() {
    if (this.saveTimer) {
      clearTimeout(this.saveTimer);
      this.saveTimer = null;
      this.saveSettings();
    }
    this.removeOverlay();
    this.stopLoadBanner('unload');
    // Plugin disabled or uninstalled (not when Obsidian closes): remove the startup cover
    if (!this.quitting) this.removeCover();
    wipeKeys(this.keys);
    this.keys = null;
    this.token = null;
  }

  // ---------------------------------------------------------------- settings
  async loadSettings() {
    const d = (await this.readSettingsFile()) || {};
    this.settings = Object.assign(defaultSettings(), d);
    this.settings.github = Object.assign(defaultSettings().github, d.github || {});
    if (!Array.isArray(this.settings.lastOpenFiles)) this.settings.lastOpenFiles = [];
    if (!Array.isArray(this.settings.recentFirst)) this.settings.recentFirst = [];
    const ss = this.settings.github.syncedShas;
    if (!ss || typeof ss !== 'object' || Array.isArray(ss)) this.settings.github.syncedShas = {};
    if (!Array.isArray(this.settings.github.excludeFolders)) this.settings.github.excludeFolders = [];
    {
      const gg = this.settings.github;
      for (const k of ['notOnConfirmed', 'onlyOnDone', 'othersOnlyDone', 'allowedNew', 'heldNew', 'remoteFolders', 'tableRows']) {
        if (!Array.isArray(gg[k])) gg[k] = [];
      }
      // 2.1.4: a vault downloaded with "Download vault from GitHub" up to 2.1.3 did not keep GitHub's folders, so
      // the devices table showed only the folders of some rule until the next sync. The files synced say which.
      if (!gg.remoteFolders.length && gg.lastSync && Object.keys(gg.syncedShas || {}).length) {
        gg.remoteFolders = VaultLockPlugin.rootsOf(Object.keys(gg.syncedShas));
      }
      gg.devices = VaultLockPlugin.cleanDevices(gg.devices);
      // This device's id is never dropped here, even if its entry is not in the local copy of the table:
      // the next sync brings the table back. Without it, the device would take its own rules for
      // another device's. If the id itself was lost, it is taken from Obsidian's storage for this vault.
      if (!gg.deviceId) {
        const sid = this.savedDeviceId();
        if (sid && /^[0-9a-f]{8,32}$/.test(sid)) gg.deviceId = sid;
      } else {
        this.saveDeviceId(gg.deviceId);
      }
    }
    if (!Array.isArray(this.settings.excludeEncrypt)) this.settings.excludeEncrypt = [];
    const bs = this.settings.backupShas;
    if (!bs || typeof bs !== 'object' || Array.isArray(bs)) this.settings.backupShas = {};
    if (typeof this.settings.localEncrypt !== 'boolean') this.settings.localEncrypt = false;
    if (!Array.isArray(this.settings.encryptFolders)) this.settings.encryptFolders = [];
    const gs = this.settings.github;
    if (!Array.isArray(gs.privateFolders)) gs.privateFolders = [];
    for (const k of ['syncEncrypt', 'plainFolders', 'encryptFolders', 'reencode']) delete gs[k]; // before 2.0
    // 2.0: GitHub repository format 3. The sync history of a 1.x repository is kept only to move that
    // repository to a new one (copyFromLegacy): 2.0 does not sync with the 1.x format.
    if (!(d.github && d.github.repoFormat === REPO_FORMAT)) {
      if (Object.keys(gs.syncedShas || {}).length && (gs.owner || '').trim() && (gs.repo || '').trim() && !gs.legacyRepo) {
        gs.legacyRepo = { owner: gs.owner.trim(), repo: gs.repo.trim(), branch: (gs.branch || 'main').trim() };
        gs.syncedRepo = this.repoIdent(gs.legacyRepo);
      }
      gs.repoFormat = REPO_FORMAT;
      this.settings.shaCache = {}; // computed for the copies of 1.x (not padded)
    }
    this.settings.github.syncOnLock = true; // now decided by the "Sync with GitHub" switch
    const st = this.settings;
    if (!Array.isArray(st.privateLocal)) st.privateLocal = [];
    // settings of earlier versions that no longer exist
    for (const k of ['localModel', 'mode', 'closeAction', 'privateOnDemand', 'pin', 'pinMinutes', 'pinOnStart', 'paused', 'syncOnIdle']) delete st[k];
    {
      const def = defaultSettings().settingsSync;
      const so = Object.assign(def, d.settingsSync && typeof d.settingsSync === 'object' ? d.settingsSync : {});
      so.kinds = Object.assign(defaultSettings().settingsSync.kinds, (d.settingsSync && d.settingsSync.kinds) || {});
      if (!Array.isArray(so.exclude)) so.exclude = [];
      so.seq = Number.isSafeInteger(so.seq) && so.seq > 0 ? so.seq : 0;
      st.settingsSync = so;
    }
    const sim = Number(st.syncIdleMinutes);
    st.syncIdleMinutes = sim > 0 ? Math.max(SYNC_IDLE_MIN, Math.round(sim)) : 0;
    const im = Number(st.inactivityMinutes);
    st.inactivityMinutes = im > 0 ? Math.round(im) : 0;
    if (!['off', 'mobile', 'all'].includes(st.quickAccess)) st.quickAccess = 'mobile';
    const qm = Math.round(Number(st.quickSyncMinutes));
    st.quickSyncMinutes = qm >= 1 ? qm : 10;
    if (typeof st.conflictFreeFields !== 'string') st.conflictFreeFields = CONFLICT_FREE_DEFAULT;
    if (!['merge', 'file'].includes(st.conflictMode)) st.conflictMode = 'merge';
    const mu = Number(st.maxUploadMB);
    st.maxUploadMB = st.maxUploadMB !== null && mu >= 0 && Number.isFinite(mu) ? Math.round(mu) : MAX_UPLOAD_MB;
    const hb = this.settings.github.heldBig;
    this.settings.github.heldBig = Array.isArray(hb) ? hb.filter((x) => x && typeof x.p === 'string' && x.s >= 0) : [];
  }

  // 2.1.6: the front matter fields that never cause a conflict on this device.
  conflictFree() {
    return conflictFreeSet(this.settings.conflictFreeFields);
  }

  static parseFolders(text) {
    return [...new Set(
      (text || '')
        .split(/[\n,;]+/)
        .map((f) => f.trim().replace(/\\/g, '/').replace(/^\/+|\/+$/g, ''))
        .filter((f) => f && f !== '.' && !f.split('/').includes('..'))
    )];
  }

  static inFolders(rel, list) {
    const r = rel.toLowerCase();
    for (const f of list || []) {
      const x = f.toLowerCase();
      if (r === x || r.startsWith(x + '/')) return true;
    }
    return false;
  }

  isEncryptExcluded(rel) {
    return !this.shouldEncryptLocal(rel);
  }

  // Local encryption of the whole vault (no folder listed)?
  normalLocalWhole() {
    const s = this.settings;
    return !!s.localEncrypt && !(s.encryptFolders || []).length;
  }

  // Folders encrypted locally with the vault key (decrypted when the vault opens). A listed folder
  // that is entirely private does not count (its notes use the private key).
  normalLocalFolders() {
    const s = this.settings;
    if (!s.localEncrypt) return [];
    const priv = this.privateFolders();
    return (s.encryptFolders || []).filter((f) => !VaultLockPlugin.inFolders(f, priv));
  }

  // This device's private folders ("Private folders"): only the ones inside the folders encrypted locally.
  ownPrivate() {
    const s = this.settings;
    if (!s.localEncrypt) return [];
    return (s.privateLocal || []).filter((f) => VaultLockPlugin.privateAllowed(f, s.encryptFolders, s.excludeEncrypt));
  }

  // Can this folder be private? It must be encrypted locally: inside one of the listed folders or,
  // with the whole vault encrypted, outside the folders not encrypted locally.
  static privateAllowed(f, encList, exclList) {
    return (encList || []).length ? VaultLockPlugin.inFolders(f, encList) : !VaultLockPlugin.inFolders(f, exclList);
  }

  // Private folders: this device's and the ones set on other devices (repository setting).
  privateFolders() {
    const g = this.settings.github || {};
    return [...new Set([...(g.privateFolders || []), ...this.ownPrivate()])];
  }

  privateOn() {
    return this.privateFolders().length > 0;
  }

  isPrivate(rel) {
    return !!rel && !SPECIAL.has(rel) && VaultLockPlugin.inFolders(rel, this.privateFolders());
  }

  // Is this path stored encrypted on this device?
  shouldEncryptLocal(rel) {
    if (SPECIAL.has(rel)) return true;
    if (this.isPrivate(rel)) return true;
    if (this.normalLocalWhole()) return !VaultLockPlugin.inFolders(rel, this.settings.excludeEncrypt);
    return VaultLockPlugin.inFolders(rel, this.normalLocalFolders());
  }

  // Is anything encrypted on this device with the vault key (the password is needed when opening)?
  // Private folders do not count: they stay encrypted when the vault opens.
  localEncOn() {
    return this.normalLocalWhole() || this.normalLocalFolders().length > 0;
  }

  // The key a path is encrypted with, here and on GitHub (null: private folders closed).
  keyFor(rel) {
    return this.isPrivate(rel) ? this.pkeys : this.keys;
  }

  // The key in memory that opens this file (null: another key, or the private folders are closed).
  keyForParsed(parsed) {
    const id = keyIdOf(parsed);
    if (this.keys && id === this.keys.id) return this.keys;
    if (this.pkeys && id === this.pkeys.id) return this.pkeys;
    return null;
  }

  async decryptAny(buf) {
    const parsed = parseEncrypted(buf);
    const k = this.keyForParsed(parsed);
    if (!k) throw new Error('encrypted with another key');
    return decryptParsed(k, parsed);
  }

  // The vault key's v2 header (also with the vault locked: it is in the verifier).
  vaultHdr() {
    if (this.keys && this.keys.v === 2) return this.keys.hdr;
    try {
      const pv = parseEncrypted(fromB64(this.settings.verifier));
      return pv.v === 2 ? pv.hdr : null;
    } catch (_) {
      return null;
    }
  }

  // Id of the private folders' key (null in a v1 vault).
  privateId() {
    const h = this.vaultHdr();
    return h ? keyIdFrom(h.subarray(8, 24), privateHeaderOf(h)) : null;
  }

  // State of the 🔒 button: 'locked' (vault locked), 'closed' (private folders encrypted),
  // 'open' (decrypted on this device) or 'none' (nothing is encrypted on this device).
  localState() {
    if (this.status === 'locked' || this.status === 'locking') return 'locked';
    if (this.status !== 'unlocked') return 'none';
    if (this.privateOn() && !this.privateOpen) return 'closed';
    if (this.localEncOn() || this.privateOn()) return 'open';
    return 'none';
  }

  syncOn() {
    return !!this.settings.github.enabled;
  }

  // Is this path uploaded encrypted to GitHub? Always (1.14: nothing is ever uploaded unencrypted).
  syncEncrypted(rel) { // eslint-disable-line no-unused-vars
    return true;
  }

  // What happens when Obsidian closes ("Save and close"): what the Local encryption and Sync switches have on.
  defaultPlan() {
    return { encrypt: this.localEncOn() || !!this.privateOpen, sync: this.syncOn() };
  }

  // The repository settings (the private folders) belong to the repository: when they change, the time
  // is recorded, so the other devices adopt them.
  markRepoConfigChanged() {
    const g = this.settings.github;
    g.cfgT = Date.now();
    this.changeSeq++; // the next sync has something to upload
  }

  // Is this path one that this device does not sync? (its rules in the devices table, new folders
  // not decided yet, and the list of versions before 1.15)
  isSyncExcluded(rel) {
    if (inTrash(rel)) return true; // Obsidian's trash
    return VaultLockPlugin.inFolders(rel, this.syncExcludedList());
  }

  async saveSettings() {
    await this.writeSettingsFile(this.settings);
    this.updateCover();
    this.updateSyncBar();
  }

  // 2.1.1: data.json is written whole or not at all (a copy first, then renamed over it): a window closed or
  // a computer turned off while saving can no longer leave it empty. A spare copy (data.backup.json) is
  // kept, read when data.json cannot be read.
  pluginDir() {
    return (this.manifest && this.manifest.dir) || `${this.app.vault.configDir || '.obsidian'}/plugins/vault-lock-crypt`;
  }

  // 2.1.13: one save at a time. Renaming a folder saves once per note, and all those saves wrote the same
  // temporary file at once: a short one over a long one left the end of the long one behind ("Unexpected
  // non-whitespace character after JSON"). Now, while one runs, the others share the next one, which writes the
  // settings as they are when it starts: whoever waits for it knows its change is in the file.
  writeSettingsFile(data) {
    this.settingsToSave = data;
    if (this.settingsNext) return this.settingsNext;
    const run = (this.settingsRun || Promise.resolve()).catch(() => {}).then(() => {
      this.settingsNext = null;
      return this.writeSettingsNow(this.settingsToSave);
    });
    this.settingsNext = run;
    this.settingsRun = run;
    return run;
  }

  async writeSettingsNow(data) {
    const text = JSON.stringify(data, null, 2);
    const dir = this.pluginDir();
    const epoch = this.settingsEpoch || 0;
    let written = false;
    if (fs && this.fsx && this.fsx.isNode) {
      try {
        const abs = this.fsx.abs(dir + '/data.json');
        const tmp = abs + TMP_EXT;
        await fs.promises.writeFile(tmp, text);
        for (let i = 0; ; i++) {
          // the window is closing and saved newer settings meanwhile (emergencyLock): this copy is not put over them
          if ((this.settingsEpoch || 0) !== epoch) {
            try { await fs.promises.unlink(tmp); } catch (_) { /* ignore */ }
            return;
          }
          try {
            await fs.promises.rename(tmp, abs);
            break;
          } catch (e) {
            if (i >= 5) throw e;
            await sleep(100 * (i + 1)); // Windows: the file is open for a moment (antivirus, search index)
          }
        }
        written = true;
      } catch (e) {
        this.log('data.json: atomic save failed, saving the usual way: ' + e.message);
      }
    }
    if (!written) await this.saveData(data);
    if (!this.lastSettingsBackup || Date.now() - this.lastSettingsBackup > SETTINGS_BACKUP_EVERY) {
      this.lastSettingsBackup = Date.now();
      try { await this.app.vault.adapter.write(dir + '/' + SETTINGS_BACKUP_FILE, text); } catch (_) { /* ignore */ }
    }
  }

  // data.json as Obsidian read it, or the spare copy when it is empty or damaged.
  async readSettingsFile() {
    let d = null;
    try { d = await this.loadData(); } catch (_) { d = null; }
    if (d && typeof d === 'object' && !Array.isArray(d)) return d;
    const a = this.app.vault.adapter;
    const dir = this.pluginDir();
    try {
      if (!(await a.exists(dir + '/data.json'))) return d; // first start: nothing to recover
      const b = await a.read(dir + '/' + SETTINGS_BACKUP_FILE);
      const j = JSON.parse(b);
      if (j && typeof j === 'object' && !Array.isArray(j)) {
        console.warn('[Vault Lock] data.json could not be read: using its spare copy (data.backup.json)');
        this.settingsRecovered = true;
        try { this.settingsSpareT = (await a.stat(dir + '/' + SETTINGS_BACKUP_FILE)).mtime; } catch (_) { /* ignore */ }
        return j;
      }
    } catch (_) { /* no spare copy */ }
    return d;
  }

  // 2.1.13: the settings came from the spare copy: it is said (it was silent), because the copy can be from before
  // the last change of the folder rules, and data.json is written again.
  async tellRecovered() {
    if (!this.settingsRecovered || this.recoveredTold) return;
    this.recoveredTold = true;
    const t = this.settingsSpareT ? ' of ' + new Date(this.settingsSpareT).toLocaleString() : '';
    this.log(`data.json was damaged: settings taken from the spare copy${t}`);
    new Notice(`Vault Lock: its settings file (data.json) was damaged and the spare copy${t} was used. Your notes are not affected. ` +
      'Before the next sync, check the folder rules in Settings → Vault Lock → Sync with GitHub, and the folders encrypted locally.', 0);
    try { await this.saveSettings(); } catch (e) { this.log('settings not saved: ' + e.message); }
  }

  // 2.1.7: ask for the password already in onload? Only when startup() will ask for it whatever it finds: local
  // encryption on (the password is always needed), or sync on with no password remembered on this device.
  earlyAskWanted() {
    if (this.settingsRecovered || !this.isConfigured() || !this.settings.verifier) return false;
    return this.coverWanted();
  }

  // ------------------------------------------------------- startup cover
  // Will the next startup ask for the password? Then Obsidian is covered from the start.
  coverWanted() {
    if (!this.isConfigured()) return false;
    if (this.localEncOn()) return true;
    if (this.syncOn()) {
      let remembered = false;
      try { remembered = !!(this.settings.rememberKey && this.canRememberKey() && this.keyStoreGet()); } catch (_) { /* ignore */ }
      return !remembered;
    }
    return false;
  }

  coverApi() {
    const css = this.app && this.app.customCss;
    const a = this.app && this.app.vault && this.app.vault.adapter;
    if (!css || typeof css.setCssEnabledStatus !== 'function') return null;
    if (!a || typeof a.write !== 'function' || typeof a.exists !== 'function') return null;
    const dir = `${this.app.vault.configDir || '.obsidian'}/snippets`;
    return { css, a, dir, file: `${dir}/${COVER_SNIPPET}.css` };
  }

  // Creates or removes the snippet according to the settings (only when something changes).
  updateCover() {
    return coverQueue(async () => {
      const api = this.coverApi();
      if (!api) return;
      const want = this.coverWanted();
      if (this.coverState === want) return;
      const { css, a, dir, file } = api;
      if (want) {
        // Visible right now (except under the lock screen): the snippet must not hide anything
        if (!this.overlay) this.markReady();
        if (!(await a.exists(dir))) await a.mkdir(dir);
        let cur = null;
        try { if (await a.exists(file)) cur = await a.read(file); } catch (_) { /* ignore */ }
        if (cur !== COVER_CSS) await a.write(file, COVER_CSS);
        if (typeof css.readSnippets === 'function') { try { await css.readSnippets(); } catch (_) { /* ignore */ } }
        if (!(css.enabledSnippets && css.enabledSnippets.has(COVER_SNIPPET))) css.setCssEnabledStatus(COVER_SNIPPET, true);
        this.log('startup cover enabled');
      } else {
        await this.dropCover(api);
        this.log('startup cover removed');
      }
      this.coverState = want;
    });
  }

  async dropCover(api) {
    const { css, a, file } = api;
    if (css.enabledSnippets && css.enabledSnippets.has(COVER_SNIPPET)) css.setCssEnabledStatus(COVER_SNIPPET, false);
    try { if (await a.exists(file)) await a.remove(file); } catch (_) { /* ignore */ }
  }

  removeCover() {
    this.coverState = undefined;
    const api = this.coverApi();
    if (!api) return Promise.resolve();
    return coverQueue(() => this.dropCover(api));
  }

  // Uncovers the window (the snippet stops hiding anything).
  markReady() {
    try {
      if (typeof document !== 'undefined' && document.body && document.body.classList) document.body.classList.add(COVER_READY);
    } catch (_) { /* ignore */ }
  }

  isConfigured() {
    return !!(this.settings.salt && this.settings.verifier);
  }

  addRibbons() {
    if ((this.ribbons && this.ribbons.length) || typeof this.addRibbonIcon !== 'function') return;
    this.lockRibbon = this.addRibbonIcon('lock', 'Encrypt or decrypt on this device', () => this.toggleLocalLock());
    this._lockIcon = null;
    this.ribbons = [
      this.lockRibbon,
      this.addRibbonIcon('refresh-cw', 'Sync with GitHub now', () => this.syncNowWithNotice()),
    ].filter(Boolean);
    this.updateLockRibbon();
  }

  removeRibbons() {
    for (const el of this.ribbons || []) {
      try { el.remove(); } catch (_) { /* ignore */ }
    }
    this.ribbons = [];
    this.lockRibbon = null;
  }

  // The 🔒 button shows the local state: closed = encrypted on this device, open = decrypted.
  updateLockRibbon() {
    const el = this.lockRibbon;
    if (!el || typeof el.setAttribute !== 'function') return;
    const st = this.localState();
    const closed = st === 'locked' || st === 'closed';
    const label = {
      locked: 'Encrypted on this device',
      closed: 'Private folders encrypted on this device — click to open them (asks the password)',
      open: 'Decrypted on this device — click to encrypt',
      none: 'Nothing is encrypted on this device (Settings → Vault Lock → Local encryption)',
    }[st];
    if (this._lockIcon !== closed) {
      this._lockIcon = closed;
      setLockIcon(el, closed);
    }
    el.setAttribute('aria-label', label);
    if (typeof el.toggleClass === 'function') el.toggleClass('vault-lock-closed', closed);
  }

  // Click on 🔒: encrypts what is decrypted, or opens the closed private folders (password).
  async toggleLocalLock() {
    if (this.status === 'unconfigured' || this.status === 'init') {
      new Notice('Vault Lock: first set a password in the plugin settings.');
      return;
    }
    const st = this.localState();
    if (st === 'locked') return this.showLockScreen();
    if (st === 'none') {
      new Notice('Vault Lock: nothing is encrypted on this device. Turn on "Local encryption" in Settings → Vault Lock (empty folder list = the whole vault).', 10000);
      return;
    }
    if (st === 'closed') return this.askOpenPrivate();
    return this.encryptNow();
  }

  askOpenPrivate(text) {
    new PasswordModal(this.app, {
      title: 'Open the private folders',
      text: text || 'Enter your password to decrypt the private folders on this device.',
      button: 'Open',
      run: (pw) => this.openPrivate(pw),
      done: () => new Notice('Vault Lock: private folders open. Click 🔒 to encrypt them again.'),
    }).open();
  }

  statusText() {
    switch (this.status) {
      case 'unconfigured': return '⚪ Protection not enabled: files are not encrypted.';
      case 'unlocked': {
        const base = this.keys ? '🔓 Notes decrypted on this device.' : '🔓 Unencrypted notes (password not loaded).';
        if (!this.privateOn()) return base;
        return base + (this.privateOpen ? ' Private folders: 🔓 open.' : ' Private folders: 🔒 encrypted (the 🔒 button opens them).');
      }
      case 'locked': return '🔒 Encrypted.';
      case 'locking': return '⏳ Encrypting…';
      default: return '…';
    }
  }

  refreshSettingTab() {
    try {
      const t = this.settingTab;
      if (t && t.drafts && Object.keys(t.drafts).length) return; // a folder list is being edited: it redraws when applied
      if (t && t.containerEl && t.containerEl.isConnected) t.display();
    } catch (_) { /* ignore */ }
  }

  skipTop() {
    return new Set([this.app.vault.configDir || '.obsidian', '.git', BACKUP_DIR]);
  }

  // Obsidian's core plugin "File recovery" keeps complete copies of the notes outside the vault.
  fileRecoveryOn() {
    try {
      const ip = this.app.internalPlugins;
      if (!ip) return false;
      const p = typeof ip.getPluginById === 'function' ? ip.getPluginById('file-recovery') : ip.plugins && ip.plugins['file-recovery'];
      return !!(p && p.enabled);
    } catch (_) {
      return false;
    }
  }

  // Is the vault inside a folder that a cloud service syncs as it is on disk? (computer only)
  cloudFolder() {
    if (!this.fsx || !this.fsx.isNode) return null;
    const base = String(this.fsx.base || '').replace(/\\/g, '/') + '/';
    const env = typeof process !== 'undefined' ? process.env || {} : {};
    for (const k of ['OneDrive', 'OneDriveCommercial', 'OneDriveConsumer']) {
      const v = env[k] && String(env[k]).replace(/\\/g, '/').replace(/\/+$/, '') + '/';
      if (v && base.toLowerCase().startsWith(v.toLowerCase())) return 'OneDrive';
    }
    const m = /\/(onedrive[^/]*|dropbox|google ?drive|icloud ?drive|mobile documents)\//i.exec(base);
    if (!m) return null;
    return /onedrive/i.test(m[1]) ? 'OneDrive' : /dropbox/i.test(m[1]) ? 'Dropbox' : /google/i.test(m[1]) ? 'Google Drive' : 'iCloud Drive';
  }

  async listFiles() {
    const { files, temps } = await this.fsx.list(this.skipTop());
    this._temps = temps;
    return files.filter((f) => f !== IDX_FILE && f !== REPO_FILE && f !== MANIFEST_FILE);
  }

  // ---------------------------------------------------------------- startup
  async startup() {
    this.log(`startup: Obsidian finished loading ${((Date.now() - (this.loadT0 || Date.now())) / 1000).toFixed(1)} s after Vault Lock loaded` +
      (this.earlyPrompt ? ' (the password screen was already up)' : ''));
    try {
      await this.startupInner();
      await this.tellRecovered();
    } finally {
      this.startupRun = null;
      if (this.startupResolve) this.startupResolve();
      // Obsidian may take the focus while it loads: back to the password field (what is typed is kept)
      try {
        const inp = this.overlay && this.overlaySubmit && this.overlay.querySelector('input');
        if (inp && document.activeElement !== inp) inp.focus();
      } catch (_) { /* ignore */ }
    }
  }

  async startupInner() {
    try {
      const api = this.coverApi();
      const en = !!(api && api.css.enabledSnippets && api.css.enabledSnippets.has(COVER_SNIPPET));
      const vis = this.coverAtLoad === null ? '?' : this.coverAtLoad ? 'window hidden' : 'window VISIBLE';
      this.log(`startup: ${vis} when the plugin loaded; snippet ${COVER_SNIPPET} ${en ? 'enabled' : 'disabled'}`);
    } catch (_) { /* ignore */ }
    try {
      await this.listFiles();
      for (const t of this._temps || []) {
        try { await this.fsx.remove(t); } catch (_) { /* ignore */ }
      }
      // 2.0: two-step verification no longer exists; its settings file is removed
      try {
        if (await this.fsx.exists(OLD_TFA_FILE)) {
          await this.fsx.remove(OLD_TFA_FILE);
          this.log('two-step verification (2FA) no longer exists in this version: its settings file was removed');
        }
      } catch (e) { this.log('could not remove ' + OLD_TFA_FILE + ': ' + e.message); }
      if (this.isConfigured() || (await this.hasEncryptedFiles(true, true))) {
        const plan = this.defaultPlan();
        // 2.1.7: with local encryption the password is asked anyway: no need to read the notes looking for an
        // encrypted one (with "Folders encrypted locally" it could read hundreds of unencrypted notes first)
        const hasEnc = plan.encrypt ? true : await this.hasEncryptedFiles();
        // 2.1.7: the password typed on the early screen is being checked or used: nothing changes here
        const typed = this.earlyPrompt && this.busy;
        if (hasEnc || plan.encrypt || plan.sync) {
          // Encrypted notes, or local encryption / sync need the key: ask for the password.
          if (!typed) this.status = 'locked';
          await this.closeFileViews({ remember: true, save: false, capture: 'ifMissing' });
          // Nothing encrypted on this device and remembered password: opens without asking for it
          if (!hasEnc && !plan.encrypt && !typed) this.rememberedKeys = await this.loadRememberedKey();
        } else {
          // Neither local encryption nor sync, and unencrypted notes: nothing to ask.
          this.status = 'unlocked';
          this.lastActivity = Date.now();
        }
        // 2.1.7: the early password screen stays as it is (with what you are typing), unless the startup found
        // a remembered password, or there is nothing to ask after all
        let keep = false;
        if (this.earlyPrompt) {
          if (this.busy) keep = true; // the password typed is being checked or used (or "Reconnect to GitHub")
          else if (this.status === 'locked' && !this.rememberedKeys && this.overlaySubmit) keep = true; // still typing
        }
        if (!keep) this.showLockScreen();
        else this.log(`password screen shown ${((Date.now() - this.loadT0) / 1000).toFixed(1)} s earlier than up to 2.1.6`);
        if (this.status === 'unlocked') this.restoreLayout();
        if (this.status === 'unlocked') this.checkPrivateLeftovers().catch(() => {});
      } else {
        // Not set up: Vault Lock asks for nothing and touches nothing (as if it were not installed) until
        // "Local encryption" or "Sync with GitHub" is turned on in its settings.
        this.status = 'unconfigured';
        this.removeOverlay();
      }
      this.updateCover();
    } catch (e) {
      console.error('[Vault Lock] startup', e);
      new Notice('Vault Lock: startup error. Check the console.');
      if (this.isConfigured()) this.renderUnlock();
      else this.removeOverlay();
    }
  }

  // all: also the private folders (which stay encrypted when the vault opens, by design).
  async hasEncryptedFiles(includeSpecial = false, all = false) {
    for (const rel of await this.listFiles()) {
      if (SPECIAL.has(rel) && !includeSpecial) continue;
      if (inTrash(rel)) continue; // what is in Obsidian's trash stays encrypted: it asks for nothing
      if (!all && this.isPrivate(rel)) continue;
      try {
        const head = await this.fsx.readHead(rel, 4096);
        if (!all && headerKdf(head) === KDF_ARGON2ID_PRIVATE) continue;
        if (isEncrypted(head) || looksInjected(head)) return true;
      } catch (_) { /* ignore */ }
    }
    return false;
  }

  // ---------------------------------------------------- encrypt / decrypt
  // opts.only: just the paths it accepts (closing the private folders).
  async encryptAll(onProgress, opts = {}) {
    if (!this.keys && !this.pkeys) throw new Error('No key in memory');
    const files = (await this.listFiles()).filter((rel) => !opts.only || opts.only(rel));
    const failed = [];
    const waiting = []; // private notes that are plain while the private folders are closed
    let done = 0;
    await runPool(files, IO_PARALLEL, async (rel) => {
      try {
        if (this.isEncryptExcluded(rel)) return;
        const keys = this.keyFor(rel);
        let buf = await this.fsx.read(rel);
        if (isEncrypted(buf)) {
          // a private note still encrypted with the vault key (the folder became private): moved to the private key
          if (!(keys && keys === this.pkeys && this.keys)) return;
          let parsed;
          try { parsed = parseEncrypted(buf); } catch (_) { return; }
          if (keyIdOf(parsed) !== this.keys.id) return;
          buf = await decryptParsed(this.keys, parsed);
        } else if (cipherLike(buf)) {
          return; // a damaged encrypted note: left as it is (it is restored from GitHub)
        }
        if (!keys) { waiting.push(rel); return; }
        const enc = await encryptBytes(keys, rel, buf);
        if (!bytesEqual(await decryptBuffer(keys, enc), buf)) throw new Error('verification failed');
        await this.fsx.write(rel, enc, this.settings.keepTimes !== false);
        await this.backupWrite(rel, enc, await this.rememberSha(rel, enc)); // only rewritten if the note changed
      } catch (e) {
        console.error('[Vault Lock] could not encrypt', rel, e);
        failed.push(rel);
      } finally {
        done++;
        if (onProgress && (done % 25 === 0 || done === files.length)) onProgress(done, files.length);
      }
    });
    if (waiting.length) this.log(`${waiting.length} private note(s) left unencrypted (private folders closed): ${waiting.join(', ')}`);
    if (!opts.only) await this.pruneBackups(files);
    await this.saveBackupState();
    return { failed, total: files.length, waiting };
  }

  // Per-file cache (date and size -> sha of its copy on GitHub) so sync does not re-read everything.
  async rememberSha(rel, enc) {
    try {
      const l = await gitBlobSha(ghPad(enc));
      const st = await this.fsx.stat(rel);
      if (!st) return l;
      if (!this.settings.shaCache) this.settings.shaCache = {};
      this.settings.shaCache[rel] = { m: st.mtime, s: st.size, l, e: true };
      return l;
    } catch (_) {
      return undefined;
    }
  }

  encryptAllSync() {
    let n = 0;
    let failed = 0;
    if ((!this.keys && !this.pkeys) || !this.fsx.isNode) return { n, failed };
    for (const rel of this.fsx.listSync(this.skipTop())) {
      try {
        if (this.isEncryptExcluded(rel)) continue;
        const keys = this.keyFor(rel);
        if (!keys) continue;
        const buf = this.fsx.readSync(rel);
        if (isEncrypted(buf) || cipherLike(buf)) continue;
        const enc = encryptBytesSync(keys, rel, buf);
        if (!bytesEqual(decryptBytesSync(keys, enc), buf)) throw new Error('verification failed');
        this.fsx.writeSync(rel, enc, this.settings.keepTimes !== false);
        this.backupWriteSync(rel, enc);
        n++;
      } catch (e) {
        failed++;
        console.error('[Vault Lock] could not encrypt', rel, e);
      }
    }
    return { n, failed };
  }

  forgetKeys() {
    wipeKeys(this.keys);
    wipeKeys(this.pkeys);
    this.keys = null;
    this.pkeys = null;
    this.privateOpen = false;
    this.token = null;
  }

  /*
   * Emergency encryption, 100% synchronous (finishes before Obsidian can
   * destroy the window). So that nothing writes plaintext afterwards:
   *   1. take the current content of every open note/canvas (even if unsaved),
   *   2. disable saving for those views (Obsidian saves on close),
   *   3. write that content already encrypted, then encrypt all other files.
   */
  emergencyLock(origin) {
    if (this.emergencyDone || this.closingPlain || (!this.keys && !this.pkeys) || !this.fsx.isNode) return false;
    if (!(this.status === 'unlocked' || this.status === 'locking')) return false;
    this.emergencyDone = true;
    // Save the layout now (synchronously) so it can be restored on the next start
    // (2.1.7: unless the tabs were already closed for the next start: the layout saved then is the good one)
    if (!this.layoutHeld) this.captureLayout();
    this.rememberRecent(); // 2.1.8
    try {
      const dir = (this.manifest && this.manifest.dir) || `${this.app.vault.configDir}/plugins/vault-lock-crypt`;
      // written whole or not at all (2.1.1): the window may be destroyed while this runs
      const abs = this.fsx.abs(dir + '/data.json');
      // (2.1.13: with a temporary file of its own: a normal save may be halfway through the other one)
      fs.writeFileSync(abs + '.quit' + TMP_EXT, JSON.stringify(this.settings, null, 2));
      fs.renameSync(abs + '.quit' + TMP_EXT, abs);
      this.settingsEpoch = (this.settingsEpoch || 0) + 1;
    } catch (_) { /* ignore */ }
    const t0 = Date.now();
    const views = new Map();
    try {
      this.app.workspace.iterateAllLeaves((leaf) => {
        const v = leaf.view;
        if (!v || !v.file || typeof v.file.path !== 'string') return;
        try {
          if (typeof v.getViewData === 'function') views.set(v.file.path, v.getViewData());
        } catch (_) { /* ignore */ }
        const noop = async () => {};
        try { v.save = noop; } catch (_) { /* ignore */ }
        try { v.requestSave = () => {}; } catch (_) { /* ignore */ }
      });
    } catch (e) {
      this.log('emergency: error reading views: ' + e.message);
    }
    let edited = 0;
    for (const [p, text] of views) {
      if (typeof text !== 'string' || this.isEncryptExcluded(p)) continue;
      const keys = this.keyFor(p);
      if (!keys) continue;
      try {
        this.fsx.writeSync(p, encryptBytesSync(keys, p, utf8(text)));
        edited++;
      } catch (e) {
        this.log('emergency: could not encrypt open note ' + p + ': ' + e.message);
      }
    }
    let res = { n: 0, failed: 0 };
    try { res = this.encryptAllSync(); } catch (e) { this.log('emergency: ' + e.message); }
    this.status = 'locked';
    this.log(`emergency encryption (${origin}): ${edited} open note(s), ${res.n} file(s) encrypted, ${res.failed} error(s), ${Date.now() - t0} ms`);
    // If for some reason the window does not close, reload so we don't keep views that can't save.
    setTimeout(() => {
      try { this.renderUnlock('Locked on close.', true); } catch (_) { /* ignore */ }
      setTimeout(() => { try { window.location.reload(); } catch (_) { /* ignore */ } }, 1500);
    }, 4000);
    return true;
  }

  // ------------------------------------------------------------ real dates
  // A note's real creation date: the oldest one known (including other devices', stored in the
  // GitHub index). Meant for templates:
  //   app.plugins.getPlugin('vault-lock-crypt').createdTime(file)
  // Windows does not let a program change a file's creation date, so a downloaded note has the
  // download date as its creation date; this function gives the right one.
  createdTime(file) {
    const f = typeof file === 'string' ? this.app.vault.getAbstractFileByPath(file) : file;
    const p = typeof file === 'string' ? file : f && f.path;
    const st = f && f.stat;
    const v = [p && this.settings.ctimes && this.settings.ctimes[p], st && st.ctime, st && st.mtime].filter((x) => typeof x === 'number' && x > 0);
    return v.length ? Math.min(...v) : Date.now();
  }

  // The known creation date follows the note (or folder) when it is renamed or moved.
  onVaultRename(f, oldPath) {
    const m = this.settings.ctimes;
    if (!m || !oldPath || !f || !f.path) return false;
    let moved = false;
    for (const k of Object.keys(m)) {
      let nk = null;
      if (k === oldPath) nk = f.path;
      else if (k.startsWith(oldPath + '/')) nk = f.path + k.slice(oldPath.length);
      if (nk && !(nk in m)) {
        m[nk] = m[k];
        delete m[k];
        moved = true;
      }
    }
    if (moved) this.saveSettings();
    return moved;
  }

  // A template can rewrite the properties while keeping the modification date. If a file changes
  // without changing its date or its size, the sync cache would not notice: that entry is
  // forgotten so the next sync reads the file again.
  onVaultModify(f) {
    const cache = this.settings.shaCache;
    const c = cache && f && f.path ? cache[f.path] : null;
    const st = f && f.stat;
    if (!c || !st || c.s !== st.size || Math.abs(c.m - st.mtime) >= 1) return false;
    delete cache[f.path];
    this.saveSoon();
    return true;
  }

  electronRemote() {
    let remote = null;
    try { remote = require('electron').remote; } catch (_) { /* ignore */ }
    if (!remote) {
      try { remote = require('@electron/remote'); } catch (_) { /* ignore */ }
    }
    return remote;
  }

  async pickFolder() {
    const remote = this.electronRemote();
    if (!remote || !remote.dialog) return null;
    const r = await remote.dialog.showOpenDialog({ properties: ['openDirectory'], title: 'Folder of the vault copy' });
    return r && !r.canceled && r.filePaths && r.filePaths[0] ? r.filePaths[0] : null;
  }

  // Copies the dates of an old copy of the vault to the notes that are still identical.
  // Dates only move backwards (if the copy's is older); the content is never touched.
  async importDatesFromFolder(dir, progress) {
    const say = (t) => { if (progress) progress(t); };
    if (!this.fsx || !this.fsx.isNode) throw new Error('Only available on the computer.');
    if (this.status !== 'unlocked' || !this.keys) throw new Error('Unlock the vault first (the password is needed).');
    dir = (dir || '').trim().replace(/^"(.*)"$/, '$1');
    let dst = null;
    try { dst = await fs.promises.stat(dir); } catch (_) { dst = null; }
    if (!dir || !dst || !dst.isDirectory()) throw new Error('Cannot find that folder.');
    if (nodePath.resolve(dir).toLowerCase() === nodePath.resolve(this.fsx.base).toLowerCase()) {
      throw new Error('That folder is the vault itself: choose the copy\'s folder.');
    }
    const bfs = new NodeFS(dir);
    say('Reading the copy…');
    const { files: bfiles } = await bfs.list(this.skipTop());
    const bset = new Set(bfiles);
    const files = (await this.listFiles()).filter((f) => !SPECIAL.has(f) && !CONFLICT_RE.test(f));
    const vset = new Set(files);
    const cmap = this.settings.ctimes || (this.settings.ctimes = {});
    const res = { restored: 0, same: 0, changed: 0, changedFixed: 0, missing: 0, failed: 0, yaml: 0, win: 0, winFailed: 0, winOff: false };
    const winList = []; // 2.1.8: Windows creation dates to set, all at once at the end
    const backupPlain = async (rel) => {
      const b = await bfs.read(rel);
      return isEncrypted(b) ? decryptBuffer(this.keys, b) : b;
    };
    // 2.1.8: the copy's creation date: its "created" property if it has one, otherwise the file's (Windows) date
    const copyCreated = (bplain, b, bm) => {
      try {
        const y = yamlCreated(fromUtf8(bplain));
        if (y) return y.t;
      } catch (_) { /* not text */ }
      return b.birthtimeMs > 0 ? Math.min(Math.round(b.birthtimeMs), bm) : bm;
    };
    // changed: the note changed since the copy (2.1.8): only its creation date comes from the copy,
    // the modification date stays (the content did change).
    const apply = async (rel, brel, bplain, changed = false, aplain = null) => {
      const b = await fs.promises.stat(bfs.abs(brel));
      const bm = Math.round(b.mtimeMs);
      const bc = copyCreated(bplain || (await backupPlain(brel)), b, bm);
      const cur = await this.fsx.stat(rel);
      if (!cur) return;
      let did = false;
      if (!changed && bm < cur.mtime - MTIME_TOL && (await this.fsx.setMtime(rel, bm, bc))) did = true;
      // 2.1.8: the note's own "created" counts as known too: a creation date is never moved forwards
      let curY = null;
      if (/\.md$/i.test(rel)) {
        try { curY = yamlCreated(fromUtf8(aplain || (await this.localPlain(rel)))); } catch (_) { curY = null; }
      }
      const known = [cmap[rel], cur.ctime, cur.mtime].filter((x) => typeof x === 'number' && x > 0);
      if ((!known.length || bc < Math.min(...known) - MTIME_TOL) && !(curY && curY.t <= bc)) {
        cmap[rel] = bc;
        did = true;
      }
      if (!(curY && curY.t <= bc)) {
        // 2.1.8: the file's creation date in Windows (what Properties shows), if it is newer
        if (process.platform === 'win32' && cur.ctime > 0 && bc < cur.ctime - MTIME_TOL) winList.push({ rel, p: this.fsx.abs(rel), t: bc });
        // 2.1.8: the note's "created" property, if it has one and it is newer (same format, modification date kept)
        if (curY && (await this.fixYamlCreated(rel, bc))) { res.yaml++; did = true; }
      }
      if (changed) { if (did) res.changedFixed++; }
      else if (did) res.restored++;
      else res.same++;
    };
    // 1) same path and same content
    const unmatched = [];
    let n = 0;
    await runPool(files, IO_PARALLEL, async (rel) => {
      n++;
      if (n % 50 === 0 || n === files.length) say(`Comparing with the copy… ${n}/${files.length}`);
      try {
        if (!bset.has(rel)) { unmatched.push(rel); return; }
        const [a, b] = await Promise.all([this.localPlain(rel), backupPlain(rel)]);
        if (!bytesEqual(a, b)) {
          // 2.1.8: changed since the copy (Linter, a template, an edit): same note, so its creation date still counts
          res.changed++;
          await apply(rel, rel, b, true, a);
          return;
        }
        await apply(rel, rel, b, false, a);
      } catch (e) {
        console.error('[Vault Lock] dates', rel, e);
        res.failed++;
      }
    });
    // 2) moved or renamed notes: same content elsewhere in the copy (only if unique)
    if (unmatched.length) {
      say('Looking for moved or renamed notes…');
      const hashOf = async (b) => gitBlobSha(b);
      const bHash = new Map(); // hash -> path in the copy (null if several)
      for (const r of bfiles) {
        if (vset.has(r)) continue;
        try {
          const h = await hashOf(await backupPlain(r));
          bHash.set(h, bHash.has(h) ? null : r);
        } catch (_) { /* ignore */ }
      }
      const vHash = new Map();
      for (const rel of unmatched) {
        try {
          const h = await hashOf(await this.localPlain(rel));
          vHash.set(rel, h);
        } catch (_) { res.failed++; }
      }
      const count = new Map();
      for (const h of vHash.values()) count.set(h, (count.get(h) || 0) + 1);
      for (const [rel, h] of vHash) {
        const br = bHash.get(h);
        if (br && count.get(h) === 1) {
          try { await apply(rel, br); } catch (_) { res.failed++; }
        } else {
          res.missing++;
        }
      }
    }
    // 2.1.8: Windows creation dates, in one go
    if (winList.length) {
      say(`Setting the creation date in Windows… (${winList.length})`);
      const w = await this.setWindowsCreated(winList);
      res.win = w.ok;
      res.winFailed = winList.length - w.ok;
      res.winOff = !!w.unavailable;
    }
    await this.saveSettings();
    return res;
  }

  // 2.1.8: the "created" property gets the date t if it holds a newer one (same format). Only the YAML line
  // changes; the modification date is kept. Notes still encrypted, or with "created" in another format, are left alone.
  async fixYamlCreated(rel, t) {
    const f = this.app.vault.getAbstractFileByPath(rel);
    if (!f || !f.stat || typeof this.app.vault.process !== 'function') return false;
    const raw = await this.fsx.read(rel);
    if (isEncrypted(raw)) return false;
    const y = yamlCreated(fromUtf8(raw));
    if (!y) return false;
    const nv = createdLike(y.raw, t);
    if (!nv || nv === y.raw) return false;
    const nt = createdValueTime(nv);
    if (nt == null || nt >= y.t) return false; // only backwards (at the precision of its format)
    const keep = f.stat.mtime;
    let done = false;
    await this.app.vault.process(f, (data) => {
      const z = yamlCreated(data);
      if (!z || z.raw !== y.raw) return data; // changed meanwhile: left alone
      done = true;
      return data.slice(0, z.from) + nv + data.slice(z.to);
    }, { mtime: keep });
    if (!done) return false;
    const st = await this.fsx.stat(rel);
    if (st && Math.abs(st.mtime - keep) > MTIME_TOL) await this.fsx.setMtime(rel, keep);
    return true;
  }

  // 2.1.8: Node cannot change a file's creation date on Windows: Windows PowerShell does it, once for the
  // whole list (read from a temporary file, deleted afterwards). Each date is checked afterwards.
  async setWindowsCreated(list) {
    if (typeof process === 'undefined' || process.platform !== 'win32') return { ok: 0, unavailable: true };
    let cp;
    let os;
    try { cp = require('child_process'); os = require('os'); } catch (_) { return { ok: 0, unavailable: true }; }
    const tmp = nodePath.join(os.tmpdir(), `vault-lock-dates-${Date.now()}.json`);
    const script =
      "$ErrorActionPreference='Stop';$l=Get-Content -LiteralPath $env:VAULT_LOCK_DATES -Raw -Encoding UTF8|ConvertFrom-Json;" +
      'foreach($e in $l){try{[System.IO.File]::SetCreationTimeUtc([string]$e.p,[DateTimeOffset]::FromUnixTimeMilliseconds([int64]$e.t).UtcDateTime)}catch{}}';
    let ran = false;
    try {
      await fs.promises.writeFile(tmp, JSON.stringify(list.map((e) => ({ p: e.p, t: e.t }))), 'utf8');
      ran = await new Promise((resolve) => {
        let child;
        try {
          child = cp.spawn('powershell.exe', ['-NoProfile', '-NonInteractive', '-Command', script], {
            env: Object.assign({}, process.env, { VAULT_LOCK_DATES: tmp }),
            windowsHide: true,
            stdio: ['ignore', 'ignore', 'pipe'],
          });
        } catch (e) {
          this.log('creation dates: PowerShell could not start: ' + (e && e.message));
          return resolve(false);
        }
        let err = '';
        child.stderr.on('data', (d) => { if (err.length < 2000) err += d; });
        const timer = setTimeout(() => { try { child.kill(); } catch (_) { /* ignore */ } }, 5 * 60000);
        child.on('error', (e) => { clearTimeout(timer); this.log('creation dates: PowerShell could not start: ' + (e && e.message)); resolve(false); });
        child.on('close', (code) => {
          clearTimeout(timer);
          if (code !== 0) this.log(`creation dates: PowerShell ended with code ${code}${err ? ': ' + err.trim().slice(0, 300) : ''}`);
          resolve(true);
        });
      });
    } finally {
      try { await fs.promises.unlink(tmp); } catch (_) { /* ignore */ }
    }
    let ok = 0;
    for (const e of list) {
      try {
        const st = await fs.promises.stat(e.p);
        if (st.birthtimeMs > 0 && Math.abs(st.birthtimeMs - e.t) <= MTIME_TOL) ok++;
      } catch (_) { /* ignore */ }
    }
    this.log(`creation dates: ${ok} of ${list.length} set in Windows`);
    return { ok, unavailable: !ran };
  }

  async importDatesWithNotice(dir) {
    const n = new Notice('Restoring dates…', 0);
    try {
      const r = await this.importDatesFromFolder(dir, (t) => n.setMessage(t));
      n.setMessage(
        `Vault Lock: dates restored on ${r.restored} note(s). ` +
          (r.same ? `${r.same} already had that date or an older one. ` : '') +
          (r.changed ? `${r.changed} have changed since the copy: they keep today's modification date` +
            (r.changedFixed ? `, and ${r.changedFixed} of them got the copy's creation date. ` : '. ') : '') +
          (r.yaml ? `"created" property corrected in ${r.yaml} note(s). ` : '') +
          (r.win ? `Creation date set in Windows on ${r.win} file(s). ` : '') +
          (r.winFailed ? (r.winOff
            ? `Windows did not let PowerShell run: the creation date of ${r.winFailed} file(s) stays only in Vault Lock (createdTime). `
            : `The Windows creation date of ${r.winFailed} file(s) could not be changed (details in the log). `) : '') +
          (r.missing ? `${r.missing} are not in the copy. ` : '') +
          (r.failed ? `${r.failed} with errors (details in the console). ` : '') +
          (r.restored && this.canSync() ? 'They will be uploaded to GitHub on the next sync.' : '')
      );
      setTimeout(() => n.hide(), 20000);
      return r;
    } catch (e) {
      n.setMessage('Vault Lock: ' + e.message);
      setTimeout(() => n.hide(), 10000);
      return null;
    }
  }

  // ------------------------------------------------------------ close guard
  installCloseGuard() {
    try {
      let remote = null;
      try { remote = require('electron').remote; } catch (_) { /* ignore */ }
      if (!remote) {
        try { remote = require('@electron/remote'); } catch (_) { /* ignore */ }
      }
      const win = window.electronWindow || (remote && remote.getCurrentWindow && remote.getCurrentWindow());
      if (!remote || !win) throw new Error('Obsidian does not expose @electron/remote');
      const vm = remote.require('vm');
      const factory = vm.runInThisContext(GUARD_SRC);
      const guard = factory(win);
      guard.setNotify(() => { this.onGuardedClose(); });
      this.closeGuard = guard;
      this.status = this.status; // apply the current status to the guard
      this.register(() => {
        try { guard.dispose(); } catch (_) { /* ignore */ }
        this.closeGuard = null;
      });
      this.log('close guard installed');
    } catch (e) {
      this.closeGuard = null;
      this.guardError = e.message;
      this.log('close guard NOT available: ' + e.message + ' (emergency encryption will be used)');
    }
  }

  async onGuardedClose() {
    this.log(`X clicked: close held (status: ${this.status})`);
    const guard = this.closeGuard;
    let release = true;
    let workFrom = Date.now();
    try {
      const until = Date.now() + 100000;
      while (this.busy && Date.now() < until) await sleep(200); // e.g. an inactivity lock in progress
      if (this.status === 'unlocked') {
        // "Save and close": what the sections have on (local encryption, sync with GitHub)
        let plan = this.defaultPlan();
        if (plan.sync && !this.isDirty()) await this.saveOpenViews(); // typing not saved yet counts as a change
        if (plan.sync && !this.isDirty()) {
          plan = { ...plan, sync: false };
          this.log('nothing changed since the last sync: GitHub is not contacted');
        }
        const work = (plan.encrypt && this.localEncOn() && !!this.keys) || (plan.sync && !!this.keys);
        if (this.settings.askOnClose && work) {
          const choice = await this.askCloseAction(plan);
          if (choice === 'cancel') {
            this.log('close cancelled by the user');
            release = false;
            if (guard) guard.cancel();
            return; // Obsidian stays open
          }
          if (choice === 'fast') {
            this.log('quick close chosen: no encryption, no sync');
            plan = { encrypt: false, sync: false };
          }
          workFrom = Date.now(); // the time spent answering does not count
        }
        this.log(`closing: ${plan.encrypt ? 'encrypt' : 'no encryption'}, ${plan.sync ? 'sync' : 'no sync'}`);
        // the private folders are always encrypted again on close (also with the quick close)
        if (this.privateOpen) {
          try { await this.closePrivate('quit'); } catch (e) { this.log('closing the private folders: ' + e.message); }
        }
        if (plan.encrypt && !this.localEncOn()) plan = { ...plan, encrypt: false };
        if (plan.encrypt && !this.keys) {
          this.log('no password loaded: cannot encrypt on close');
          plan = { encrypt: false, sync: false };
        }
        // The next startup will ask for the password: Obsidian must not open any note before that
        if (this.coverWanted()) {
          this.renderBusy('Closing…');
          await this.hideTabsForNextStart();
        }
        if (plan.encrypt) await this.lock('quit', { sync: plan.sync });
        else await this.closePlain(plan.sync && !!this.keys);
      } else if (this.coverWanted()) {
        await this.hideTabsForNextStart();
      }
      this.log(`close finished (status: ${this.status})`);
    } catch (e) {
      this.log('error encrypting before close: ' + e.message);
      try { this.emergencyLock('guard'); } catch (_) { /* ignore */ }
    } finally {
      if (release) {
        try { await this.settleBeforeClose(workFrom); } catch (_) { /* ignore */ }
        try { if (guard) guard.release(); } catch (_) { /* ignore */ }
      }
    }
  }

  // Closing the tabs leaves Obsidian with work pending for a moment (saving the layout…). Closing the
  // window right away (quick close) made Obsidian's main process fail on Windows with "Cannot read
  // properties of undefined (reading 'origin')": a message from the window arrived once it was gone.
  // So the layout is saved now, and the window closes at least CLOSE_SETTLE_MS after the work began.
  async settleBeforeClose(from) {
    const ws = this.app.workspace;
    try {
      const r = ws && ws.requestSaveLayout;
      if (r && typeof r.run === 'function') await r.run();
      else if (ws && typeof ws.saveLayout === 'function') await ws.saveLayout();
    } catch (e) {
      this.log('saving the layout before closing: ' + e.message);
    }
    const left = CLOSE_SETTLE_MS - (Date.now() - from);
    if (left > 0) {
      if (!this.overlay) this.renderBusy('Closing…');
      await sleep(left);
    }
  }

  // Saves the open notes now (Obsidian saves them a moment after typing).
  async saveOpenViews() {
    const views = [];
    try {
      this.app.workspace.iterateAllLeaves((leaf) => {
        const v = leaf.view;
        if (v && v.file && typeof v.save === 'function') views.push(v);
      });
    } catch (_) { /* ignore */ }
    for (const v of views) {
      try { await v.save(); } catch (_) { /* ignore */ }
    }
    if (views.length) await sleep(100); // the change events arrive right after
  }

  // Close without encrypting: saves the notes, syncs if requested
  // and forgets the key. Notes stay readable on this device until the next lock.
  async closePlain(sync) {
    this.closingPlain = true; // keep the emergency encryption from acting when the window closes
    this.busy = true;
    try {
      await this.closeFileViews({ remember: true, save: true, capture: 'always' });
      if (sync && this.settings.github.syncOnLock && this.canSync()) {
        this.renderBusy('Syncing with GitHub…');
        try {
          const r = await this.syncToGitHub((t, d, n) => this.setBusyText(t, d, n));
          this.log('sync on exit: ' + this.syncSummary(r));
        } catch (e) {
          this.log('sync on exit failed: ' + e.message);
        }
      }
    } finally {
      this.busy = false;
      this.forgetKeys();
    }
  }

  // Close window ("Close Obsidian" on): 'save' | 'fast' | 'cancel'. No answer within CLOSE_ASK_S
  // seconds -> 'save'. plan: what "Save and close" will do.
  askCloseAction(plan) {
    const enc = !!(plan.encrypt && this.localEncOn());
    const sync = !!plan.sync;
    return new Promise((resolve) => {
      let left = CLOSE_ASK_S;
      let done = false;
      const box = this.overlayBox();
      box.createDiv({ cls: 'vault-lock-icon', text: '🔐' });
      box.createEl('h2', { text: 'Close Obsidian' });
      const what = enc && sync ? 'encrypts the notes on this device and syncs with GitHub' : enc ? 'encrypts the notes on this device' : 'syncs your changes with GitHub';
      box.createEl('p', { cls: 'vault-lock-info', text: `"Save and close" ${what}. Your notes are already saved either way.` });
      const count = box.createEl('p', { cls: 'vault-lock-info' });
      const col = box.createDiv({ cls: 'vault-lock-choices' });
      const mk = (text, v, cls, hint) => {
        const b = col.createEl('button', { text, cls: cls || '' });
        if (hint) b.setAttribute('title', hint);
        b.addEventListener('click', () => finish(v));
        return b;
      };
      mk('💾 Save and close', 'save', 'mod-cta');
      mk('⚡ Close now (skip encryption and sync)', 'fast', '',
        (enc ? 'The notes stay unencrypted on this device until it encrypts again. ' : '') +
          (sync ? 'Your changes are uploaded the next time Obsidian opens; editing on another device before that creates conflict copies.' : ''));
      mk("↩️ Don't close", 'cancel');
      const warn = [];
      if (enc) warn.push('notes stay unencrypted on this device until it encrypts again');
      if (sync) warn.push('changes are uploaded the next time Obsidian opens (editing elsewhere before that creates conflict copies)');
      box.createEl('p', {
        cls: 'vault-lock-warning',
        text: '"Close now": ' + warn.join('; ') + '.' + (this.privateOn() ? ' The private folders are encrypted anyway.' : ''),
      });
      const finish = (v) => {
        if (done) return;
        done = true;
        clearInterval(timer);
        if (v === 'cancel') this.showLockScreen();
        resolve(v);
      };
      const tick = () => count.setText(`With no answer, "Save and close" applies in ${left} s…`);
      tick();
      const timer = setInterval(() => {
        left--;
        if (left <= 0) finish('save');
        else tick();
      }, 1000);
      this.overlaySubmit = () => finish('save');
    });
  }

  // --------------------------------------------------------------- close log
  logPath() {
    const dir = (this.manifest && this.manifest.dir) || `${this.app.vault.configDir}/plugins/vault-lock-crypt`;
    return this.fsx.abs(dir + '/close-log.txt');
  }

  log(msg) {
    console.log('[Vault Lock]', msg);
    if (!this.fsx || !this.fsx.isNode) return;
    try { fs.appendFileSync(this.logPath(), `${new Date().toLocaleString()}  ${msg}\n`); } catch (_) { /* ignore */ }
  }

  trimLog() {
    try {
      const p = this.logPath();
      if (fs.existsSync(p) && fs.statSync(p).size > 64 * 1024) {
        const lines = fs.readFileSync(p, 'utf8').split('\n');
        fs.writeFileSync(p, lines.slice(-200).join('\n'));
      }
    } catch (_) { /* ignore */ }
  }

  // opts.scope: 'normal' (default: everything except the private folders, which stay encrypted),
  // 'private' (only the private folders) or 'all'.
  async decryptAll(password, onProgress, opts = {}) {
    const scope = opts.scope || 'normal';
    const files = this.firstFiles(await this.listFiles()); // 2.1.8: open tabs and recent notes first
    const cache = new Map();
    if (this.keys) cache.set(this.keys.id, Promise.resolve(this.keys));
    if (this.pkeys) cache.set(this.pkeys.id, Promise.resolve(this.pkeys));
    const moved = []; // encrypted for another path (moved while encrypted, or swapped on GitHub)
    let kdfChain = Promise.resolve(); // other keys are derived one after another (memory on mobile)
    const failed = [];
    const repaired = [];
    const damaged = []; // encrypted text changed: they cannot be decrypted (restored from GitHub by the caller)
    const written = []; // decrypted on disk (Obsidian reads them again afterwards)
    let done = 0;
    try {
      await runPool(files, IO_PARALLEL, async (rel) => {
        try {
          if (SPECIAL.has(rel)) return; // always stays encrypted
          if (inTrash(rel)) return; // Obsidian's trash: stays encrypted (see encryptBeforeRemoving)
          const privPath = this.isPrivate(rel);
          if (scope === 'normal' && privPath) return; // the private folders stay closed
          const inScope = !(scope === 'private' && !privPath); // a damaged note is reported in its own scope
          // first only the start of the file: without the encryption mark, it is not read in full
          const head = await this.fsx.readHead(rel, 4096);
          const injected = !isEncrypted(head) && looksInjected(head);
          if (!isEncrypted(head) && !injected) {
            if (inScope && cipherLike(head)) damaged.push(rel); // the mark, but characters were typed into it
            return;
          }
          let buf = await this.fsx.read(rel);
          if (injected) {
            // another plugin added properties on top of the encrypted note: they are dropped and the note is recovered
            buf = extractInjected(buf);
            if (!buf) {
              if (inScope && cipherStartIn(fromUtf8(head)) >= 0) damaged.push(rel);
              return;
            }
            repaired.push(rel);
          }
          if (!isEncrypted(buf)) return;
          let parsed = null;
          try { parsed = parseEncrypted(buf); } catch (_) { /* damaged */ }
          if (!parsed) {
            if (!inScope) return;
            throw damagedError(rel, 'its encrypted text is too short');
          }
          const privKey = isPrivateParsed(parsed);
          if (scope === 'normal' && privKey) return;
          if (scope === 'private' && !privPath && !privKey) return;
          const id = keyIdOf(parsed);
          let kp = cache.get(id);
          if (!kp) {
            // characters missing or added: damaged (no point deriving a key for it)
            if (!strictCipherBody(buf)) throw damagedError(rel, 'characters are missing from its encrypted text');
            if (!password || cache.size > MAX_EXTRA_KEYS) throw new Error('encrypted with another key');
            kp = kdfChain.then(() => deriveKeysFor(password, parsed));
            kdfChain = kp.catch(() => {});
            cache.set(id, kp);
          }
          const key = await kp;
          let dec;
          try {
            dec = await decryptParsed(key, parsed);
          } catch (e) {
            // the right key (this password, this vault) and it does not authenticate: the text was changed
            if (key === this.keys || key === this.pkeys || id === this.privateId()) {
              throw damagedError(rel, 'its encrypted text was changed (authentication failed)');
            }
            throw e;
          }
          if (parsed.v === 2 && !(await pathTagOk(key, rel, parsed, dec))) moved.push(rel);
          const plain = await this.unwrapInjected(dec, await kp);
          if (plain !== dec && !injected) repaired.push(rel);
          await this.fsx.write(rel, plain, this.settings.keepTimes !== false);
          written.push(rel);
          const ek = this.keyFor(rel) || this.keys;
          if (ek) {
            const ce = await encryptBytes(ek, rel, plain);
            await this.backupWrite(rel, ce, await this.rememberSha(rel, ce)); // only written if it changed
          }
        } catch (e) {
          if (e && e.damaged) {
            console.warn('[Vault Lock] damaged encrypted note', e.message);
            damaged.push(rel);
          } else {
            console.error('[Vault Lock] could not decrypt', rel, e);
            failed.push(rel);
          }
        } finally {
          done++;
          if (onProgress && (done % 25 === 0 || done === files.length)) onProgress(done, files.length);
        }
      });
    } finally {
      for (const kp of cache.values()) {
        try { const k = await kp; if (k !== this.keys && k !== this.pkeys) wipeKeys(k); } catch (_) { /* ignore */ }
      }
    }
    for (const r of damaged) {
      const i = repaired.indexOf(r);
      if (i >= 0) repaired.splice(i, 1);
    }
    await this.saveBackupState();
    if (repaired.length) {
      this.log(`recovered ${repaired.length} note(s) with properties added by another plugin: ${repaired.join(', ')}`);
      new Notice(
        `Vault Lock: ${repaired.length} encrypted note(s) had been modified by another plugin while they were encrypted ` +
          '(for example Linter, or a template that adds properties). They were recovered as they were.',
        12000
      );
    }
    if (moved.length) {
      this.log(`decrypted, but encrypted for another path: ${moved.join(', ')}`);
      new Notice(
        `Vault Lock: ${moved.length} note(s) were encrypted under another name (moved while encrypted, or swapped on GitHub): ` +
          `${moved.slice(0, 5).join(', ')}${moved.length > 5 ? '…' : ''}. Check their content.`,
        15000
      );
    }
    return { failed, total: files.length, repaired, moved, damaged, written };
  }

  // ------------------------------------------------- remembered password
  // The key (not the password) is stored in Obsidian's local storage on this device, outside the
  // vault, and on the computer it is also protected by the system (Windows/macOS).
  // Only allowed without local encryption: if anything is encrypted on this device, it is forgotten.
  safeStorage() {
    try {
      const remote = this.electronRemote();
      const ss = remote && remote.safeStorage;
      if (ss && ss.isEncryptionAvailable()) {
        // Linux without a keyring: Electron falls back to a fixed key, which protects nothing
        try { if (typeof ss.getSelectedStorageBackend === 'function' && ss.getSelectedStorageBackend() === 'basic_text') return null; } catch (_) { /* ignore */ }
        return ss;
      }
    } catch (_) { /* ignore */ }
    return null;
  }

  keyStoreGet() {
    try {
      if (typeof this.app.loadLocalStorage === 'function') return this.app.loadLocalStorage(KEY_STORE) || null;
      return window.localStorage.getItem(KEY_STORE + ':' + this.app.vault.getName());
    } catch (_) {
      return null;
    }
  }

  keyStoreSet(v) {
    try {
      if (typeof this.app.saveLocalStorage === 'function') this.app.saveLocalStorage(KEY_STORE, v);
      else if (v === null) window.localStorage.removeItem(KEY_STORE + ':' + this.app.vault.getName());
      else window.localStorage.setItem(KEY_STORE + ':' + this.app.vault.getName(), v);
      this.updateCover();
    } catch (e) {
      console.error('[Vault Lock] remembered key', e);
    }
  }

  // Not while notes are encrypted with the vault key on this device (private folders do not count:
  // their key is never remembered).
  canRememberKey() {
    return !this.localEncOn();
  }

  forgetRememberedKey() {
    this.keyStoreSet(null);
    if (this.fsx && !this.fsx.isNode) this.wrapKeyDelete(); // without it, a copy of the stored key opens nothing
  }

  // Mobile: the key that wraps the remembered key (non-extractable, in IndexedDB), one per vault.
  idbKeyName() {
    return 'wrap:' + ((this.app && this.app.appId) || this.app.vault.getName());
  }

  async wrapKeyGet(create) {
    const id = this.idbKeyName();
    let k = await idbRun('readonly', (s) => s.get(id));
    if (!k && create) {
      const nk = await subtle.generateKey({ name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);
      await idbRun('readwrite', (s) => s.put(nk, id));
      k = await idbRun('readonly', (s) => s.get(id)); // as it was stored
    }
    return k || null;
  }

  async wrapKeyDelete() {
    try { await idbRun('readwrite', (s) => s.delete(this.idbKeyName())); } catch (_) { /* no IndexedDB here: nothing to delete */ }
  }

  // How the remembered key is protected on this device: 'os' (computer: Windows/macOS user),
  // 'idb' (mobile: wrapped with a non-extractable key; on iPhone/iPad kept by the system keychain),
  // 'none' (stored as it is).
  async rememberKeysIfAllowed() {
    if (!this.settings.rememberKey || !this.canRememberKey() || !this.keys || !this.settings.salt) return false;
    try {
      const base = { v: 2, salt: this.settings.salt, hdr: toB64(this.keys.hdr) };
      let o = null;
      const ss = this.safeStorage();
      if (ss) o = { ...base, raw: Buffer.from(ss.encryptString(toB64(this.keys.raw))).toString('base64'), prot: 'os' };
      if (!o && !this.fsx.isNode) {
        try {
          const wk = await this.wrapKeyGet(true);
          if (wk) {
            const iv = randomBytes(12);
            const ct = new Uint8Array(await subtle.encrypt({ name: 'AES-GCM', iv, additionalData: utf8(WRAP_AD) }, wk, this.keys.raw));
            o = { ...base, raw: toB64(concat(iv, ct)), prot: 'idb' };
          }
        } catch (e) {
          this.log('remembered key: the protected storage of this device is not available (' + e.message + ')');
        }
      }
      if (!o) o = { ...base, raw: toB64(this.keys.raw), prot: 'none' };
      if (!this.settings.rememberKey || !this.keys) return false; // turned off meanwhile
      this.keyStoreSet(JSON.stringify(o));
      this.rememberProt = o.prot;
      return true;
    } catch (e) {
      console.error('[Vault Lock] remembered key', e);
      return false;
    }
  }

  async loadRememberedKey() {
    if (!this.settings.rememberKey || !this.canRememberKey() || !this.settings.salt || !this.settings.verifier) return null;
    const v = this.keyStoreGet();
    if (!v) return null;
    try {
      const o = JSON.parse(v);
      if (o.salt !== this.settings.salt) throw new Error('different key');
      let raw;
      if (o.prot === 'os') {
        const ss = this.safeStorage();
        if (!ss) return null;
        raw = fromB64(ss.decryptString(Buffer.from(o.raw, 'base64')));
      } else if (o.prot === 'idb') {
        const wk = await this.wrapKeyGet(false);
        if (!wk) throw new Error('the key that protected it is gone');
        const b = fromB64(o.raw);
        raw = new Uint8Array(await subtle.decrypt({ name: 'AES-GCM', iv: b.subarray(0, 12), additionalData: utf8(WRAP_AD) }, wk, b.subarray(12)));
      } else {
        raw = fromB64(o.raw);
      }
      const keys = await keysFromRaw(raw, fromB64(o.salt), o.hdr ? fromB64(o.hdr) : null);
      raw.fill(0);
      if (fromUtf8(await decryptBuffer(keys, fromB64(this.settings.verifier))) !== VERIFIER_TEXT) throw new Error('does not match');
      this.rememberProt = o.prot;
      keys.storedProt = o.prot;
      return keys;
    } catch (e) {
      console.error('[Vault Lock] remembered key not valid', e);
      this.forgetRememberedKey(); // e.g. the password was changed on another device
      return null;
    }
  }

  // If anything starts being encrypted on this device, the remembered key is forgotten.
  checkRememberAllowed() {
    if (this.settings.rememberKey && !this.canRememberKey()) {
      this.settings.rememberKey = false;
      this.forgetRememberedKey();
      new Notice('Vault Lock: since something is now encrypted on this device, the password is no longer remembered.', 10000);
      return false;
    }
    return true;
  }

  // ------------------------------------------------------- quick access (2.1.2)
  // Before the sync on opening, a screen with two buttons: "Quick access" opens the notes at once and
  // leaves the sync for later (quickSyncMinutes, in the background); "Sync and access" syncs first, as
  // before. Only on the devices chosen in "Quick access when opening" (by default phones and tablets).
  quickAccessHere() {
    const q = this.settings.quickAccess;
    return q === 'all' || (q === 'mobile' && this.isMobilePlatform());
  }

  quickSyncMinutes() {
    const n = Math.round(Number(this.settings.quickSyncMinutes));
    return n >= 1 ? n : 10;
  }

  // true = sync now (screen "Syncing…"), false = quick access (the sync is scheduled).
  async syncNowOrLater() {
    if (!this.quickAccessHere()) return true;
    const now = await this.askStartupSync();
    if (now) {
      this.renderBusy('Syncing with GitHub…');
    } else {
      this.renderBusy('Opening…');
      this.deferredSyncAt = Date.now() + this.quickSyncMinutes() * 60000;
      this.log(`quick access: sync with GitHub in ${this.quickSyncMinutes()} min`);
    }
    return now;
  }

  askStartupSync() {
    return new Promise((resolve) => {
      const box = this.overlayBox();
      box.createDiv({ cls: 'vault-lock-icon', text: '🔐' });
      box.createEl('h2', { text: 'Vault Lock' });
      const g = this.settings.github;
      box.createEl('p', {
        cls: 'vault-lock-info',
        text: g.lastSync ? 'Last sync with GitHub: ' + new Date(g.lastSync).toLocaleString() + '.' : 'Not synced with GitHub yet.',
      });
      const mark = this.interruptedSync();
      if (mark) {
        box.createEl('p', {
          cls: 'vault-lock-warning',
          text: `The last sync did not finish: it stopped at "${mark.at}" (${new Date(mark.t).toLocaleTimeString()}). ` +
            'Syncing again goes on from there. Keep Obsidian open and the screen on until it ends.',
        });
      }
      const btns = box.createDiv({ cls: 'vault-lock-buttons vault-lock-quick' });
      const quick = btns.createEl('button', { cls: 'mod-cta', text: '⚡ Quick access' });
      const sync = btns.createEl('button', { text: '🔄 Sync and access' });
      box.createEl('p', {
        cls: 'vault-lock-info',
        text: `Quick access opens the notes now; the sync with GitHub runs in the background about ${this.quickSyncMinutes()} min later (or with the 🔄 button). ` +
          'Sync and access first downloads what changed on your other devices.',
      });
      let done = false;
      const pick = (v) => {
        if (done) return;
        done = true;
        this.overlaySubmit = null;
        resolve(v);
      };
      quick.addEventListener('click', () => pick(false));
      sync.addEventListener('click', () => pick(true));
      this.overlaySubmit = () => pick(false);
      setTimeout(() => { try { quick.focus(); } catch (_) { /* ignore */ } }, 50);
    });
  }

  // The sync left for later by "Quick access": a normal sync (uploads and downloads), in the background.
  async runDeferredSync() {
    try {
      const t0 = Date.now();
      const r = await this.syncToGitHub();
      this.log(`sync after quick access in ${((Date.now() - t0) / 1000).toFixed(1)} s: ${this.syncSummary(r)}`);
      if (r.downloaded || r.deletedLocal || r.conflicts) new Notice('Vault Lock: ' + this.syncSummary(r), 8000);
      this.refreshSettingTab();
    } catch (e) {
      this.log('sync after quick access failed: ' + e.message);
      if (!e.repoGone) new Notice('Vault Lock: the sync after quick access failed (' + e.message + '). Use the 🔄 button to try again.', 10000);
    }
  }

  // Opening with the remembered key: no password.
  async autoUnlock() {
    const keys = this.rememberedKeys;
    this.rememberedKeys = null;
    if (!keys) return;
    while (this.busy) await sleep(20);
    this.busy = true;
    this.renderBusy('Opening…');
    try {
      this.keys = keys;
      // a key remembered by an earlier version, unprotected: stored again with this device's protection
      if (keys.storedProt === 'none' && !this.fsx.isNode) this.rememberKeysIfAllowed();
      await this.loadToken();
      if (!this.token || !this.settings.github.owner) await this.restoreConfigBackup();
      if (this.settings.github.syncOnUnlock && this.canSync() && (await this.syncNowOrLater())) {
        try {
          const r = await this.syncToGitHub((t, d, n) => this.setBusyText(t, d, n));
          if (r.downloaded || r.deletedLocal || r.conflicts) new Notice(this.syncSummary(r), 8000);
        } catch (e) {
          console.error('[Vault Lock] sync on opening', e);
          if (!e.repoGone) new Notice('Vault Lock: could not fetch the changes from GitHub (' + e.message + '). Opening the local copy.', 12000);
        }
      }
      this.status = 'unlocked';
      this.lastActivity = Date.now();
      this.showLockScreen();
      try { await this.writeConfigBackup(); } catch (e) { this.log('settings backup not written: ' + e.message); }
      await this.refreshOpenViews();
      this.restoreLayout();
      this.leftovers = this.checkPrivateLeftovers().catch(() => 0); // in the background
      this.questionsSoon();
    } catch (e) {
      console.error('[Vault Lock] opening with the remembered key', e);
      wipeKeys(this.keys);
      this.keys = null;
      this.token = null;
      this.status = 'locked';
      this.renderUnlock('Type your password (' + e.message + ').');
    } finally {
      this.busy = false;
    }
  }

  // Removes what another plugin added on top of an encrypted note and decrypts the note inside (up to 3
  // times, in case the whole thing was encrypted again afterwards).
  async unwrapInjected(plain, keys) {
    let cur = plain;
    for (let i = 0; i < 3; i++) {
      const inner = extractInjected(cur);
      if (!inner) break;
      try { cur = await decryptBuffer(keys || this.keys, inner); } catch (_) { break; }
    }
    return cur;
  }

  async newVerifier(keys) {
    return toB64(await encryptBytes(keys, '__verifier__', utf8(VERIFIER_TEXT)));
  }

  async verifyPassword(pw) {
    if (this.isConfigured()) {
      let parsed;
      try { parsed = parseEncrypted(fromB64(this.settings.verifier)); } catch (_) { return null; }
      const keys = await deriveKeysFor(pw, parsed);
      try {
        if (fromUtf8(await decryptParsed(keys, parsed)) === VERIFIER_TEXT) return keys;
      } catch (_) { /* wrong password */ }
      wipeKeys(keys);
      return null;
    }
    // Recovery: no settings, but encrypted files exist
    for (const rel of await this.listFiles()) {
      let buf;
      try { buf = await this.fsx.read(rel); } catch (_) { continue; }
      if (!isEncrypted(buf)) continue;
      let parsed;
      let keys;
      try {
        parsed = parseEncrypted(buf);
        keys = await deriveKeysFor(pw, parsed);
      } catch (_) {
        continue; // damaged file or unsupported parameters: try the next one
      }
      try {
        await decryptParsed(keys, parsed);
      } catch (_) {
        wipeKeys(keys);
        return null;
      }
      this.settings.salt = toB64(parsed.salt);
      this.settings.verifier = await this.newVerifier(keys);
      await this.saveSettings();
      return keys;
    }
    return null;
  }

  // ------------------------------------------------------------------ token
  async loadToken() {
    this.token = null;
    const t = this.settings.github.tokenEnc;
    if (!t || !this.keys) return;
    try {
      this.token = fromUtf8(await decryptBuffer(this.keys, fromB64(t)));
    } catch (_) {
      new Notice('Vault Lock: could not decrypt the GitHub token. Please enter it again.');
    }
  }

  // Stores the GitHub user, repository, branch and token in the vault (encrypted). It travels
  // to GitHub with everything else, so after reinstalling the plugin the password is enough.
  async writeConfigBackup() {
    if (!this.keys || this.status !== 'unlocked' || !this.fsx) return;
    const g = this.settings.github;
    if (!g.owner && !this.token) return;
    const json = JSON.stringify({
      v: 1,
      github: { enabled: g.enabled, owner: g.owner, repo: g.repo, branch: g.branch, syncOnLock: g.syncOnLock, syncOnUnlock: g.syncOnUnlock, commitMessage: g.commitMessage },
      token: this.token || null,
    });
    try {
      if (await this.fsx.exists(CFG_FILE)) {
        const cur = await this.fsx.read(CFG_FILE);
        if (isEncrypted(cur) && fromUtf8(await decryptBuffer(this.keys, cur)) === json) return; // unchanged
      }
    } catch (_) { /* rewrite */ }
    await this.fsx.write(CFG_FILE, await encryptBytes(this.keys, CFG_FILE, utf8(json)));
  }

  async restoreConfigBackup() {
    try {
      if (!this.keys || !(await this.fsx.exists(CFG_FILE))) return false;
      const buf = await this.fsx.read(CFG_FILE);
      if (!isEncrypted(buf)) return false;
      const cfg = JSON.parse(fromUtf8(await decryptBuffer(this.keys, buf)));
      const g = this.settings.github;
      if (!g.owner && cfg.github) {
        for (const k of ['enabled', 'owner', 'repo', 'branch', 'syncOnLock', 'syncOnUnlock', 'commitMessage']) {
          if (cfg.github[k] !== undefined) g[k] = cfg.github[k];
        }
      }
      if (!this.token && cfg.token) {
        this.token = cfg.token;
        g.tokenEnc = toB64(await encryptBytes(this.keys, '__token__', utf8(cfg.token)));
      }
      await this.saveSettings();
      new Notice('Vault Lock: GitHub settings and token restored from the vault.', 8000);
      return true;
    } catch (e) {
      console.error('[Vault Lock] restore settings', e);
      return false;
    }
  }

  async setToken(value) {
    if (!this.keys) return;
    const v = (value || '').trim();
    this.token = v || null;
    this.settings.github.tokenEnc = v ? toB64(await encryptBytes(this.keys, '__token__', utf8(v))) : null;
    await this.saveSettings();
    try { await this.writeConfigBackup(); } catch (e) { this.log('settings backup not written: ' + e.message); }
  }

  // --------------------------------------------------------------- open views
  // Views that edit the file and are not notes (canvas, Excalidraw, Kanban…): reloading them
  // with encrypted content could rewrite it. Only those are emptied when locking; notes and
  // sidebars stay as they are (the lock screen covers them).
  isRiskyLeaf(leaf) {
    let type = '';
    try { type = leaf.getViewState().type; } catch (_) { /* ignore */ }
    if (type === 'markdown' || type === 'empty') return false;
    const v = leaf.view;
    return !!(v && typeof v.getViewData === 'function');
  }

  // Saves the open views and empties only the risky ones. Returns how many were emptied.
  async closeFileViews({ remember, save, capture, encrypting, only }) {
    const leaves = [];
    const paths = [];
    const types = [];
    this.app.workspace.iterateAllLeaves((leaf) => {
      let st;
      try { st = leaf.getViewState(); } catch (_) { return; }
      const file = st && st.state && st.state.file;
      if (typeof file === 'string') { leaves.push(leaf); paths.push(file); types.push(st.type); }
    });
    if (save) {
      for (const leaf of leaves) {
        if (this.emergencyDone) break; // already encrypted in emergency mode: never write plaintext again
        const v = leaf.view;
        if (v && typeof v.save === 'function') {
          try { await v.save(); } catch (e) { this.log(`could not save an open note before encrypting (${(v.file && v.file.path) || '?'}): ${e.message}`); }
        }
      }
    }
    // When encrypting, also the notes about to be encrypted: they are closed while still plain, so that
    // no editor keeps the encrypted text (another plugin could add properties to it and save it).
    const inScope = (k) => (only ? only(paths[k]) : true);
    // 2.1.7: only views that show the note itself. Linked side panels (outline, backlinks…) only name the note:
    // they never hold its text, and emptying them lost them from the layout.
    const risky = leaves.filter((l, k) => inScope(k) && (this.isRiskyLeaf(l) || (encrypting && FILE_VIEWS.has(types[k]) && /\.md$/i.test(paths[k]) && this.shouldEncryptLocal(paths[k]))));
    // 2.1.7: if the tabs were already closed for the next start (hideTabsForNextStart), the layout saved then is
    // the good one. Saving it again here kept the layout with the tabs already empty: on opening, empty tabs.
    if (risky.length && capture !== 'never' && !this.layoutHeld && (capture === 'always' || !this.settings.savedLayout)) this.captureLayout();
    for (const leaf of risky) {
      try { await leaf.setViewState({ type: 'empty' }); } catch (_) { /* ignore */ }
    }
    if (encrypting && risky.length) await sleep(400); // lets other plugins that react to the note change finish
    if (remember && paths.length) this.settings.lastOpenFiles = [...new Set(paths)].slice(0, 20);
    await this.saveSettings();
    this.log(`tabs: ${leaves.length} open, ${risky.length} emptied (canvas or other)`);
    return risky.length;
  }

  // When Obsidian closes, if the next startup will ask for the password: saves the layout, closes
  // the file tabs and saves the workspace like that. Obsidian starts with no note open (nothing to see
  // before the lock screen) and on unlocking everything is reopened as it was.
  async hideTabsForNextStart() {
    const ws = this.app.workspace;
    const unlocked = this.status === 'unlocked' && !this.emergencyDone;
    const leaves = [];
    const paths = [];
    ws.iterateAllLeaves((leaf) => {
      let st;
      try { st = leaf.getViewState(); } catch (_) { return; }
      const file = st && st.state && st.state.file;
      if (typeof file !== 'string') return;
      // linked side panels (outline, links…) stay; notes don't
      let root = null;
      try { root = typeof leaf.getRoot === 'function' ? leaf.getRoot() : null; } catch (_) { /* ignore */ }
      const side = root && (root === ws.leftSplit || root === ws.rightSplit);
      if (side && !FILE_VIEWS.has(st.type)) return;
      leaves.push(leaf);
      paths.push(file);
    });
    if (!leaves.length) return 0;
    if (unlocked) {
      for (const leaf of leaves) {
        const v = leaf.view;
        if (v && typeof v.save === 'function') {
          try { await v.save(); } catch (e) { this.log(`could not save an open note (${(v.file && v.file.path) || '?'}): ${e.message}`); }
        }
      }
    }
    if (!this.layoutHeld && (unlocked || !this.settings.savedLayout)) this.captureLayout();
    this.layoutHeld = true; // 2.1.7: from now on the saved layout is not replaced (the tabs are about to be emptied)
    this.settings.lastOpenFiles = [...new Set(paths)].slice(0, 20);
    for (const leaf of leaves) {
      try { await leaf.setViewState({ type: 'empty' }); } catch (_) { /* ignore */ }
    }
    await this.saveSettings();
    await this.saveWorkspaceNow();
    this.log(`tabs closed until the next unlock: ${leaves.length}`);
    return leaves.length;
  }

  // Writes Obsidian's workspace (workspace.json) now, without waiting for its delayed save.
  async saveWorkspaceNow() {
    const ws = this.app.workspace;
    try {
      if (typeof ws.saveLayout === 'function') return void (await ws.saveLayout());
      if (typeof ws.requestSaveLayout === 'function') {
        ws.requestSaveLayout();
        if (typeof ws.requestSaveLayout.run === 'function') await ws.requestSaveLayout.run();
      }
    } catch (e) {
      this.log('could not save the workspace: ' + e.message);
    }
  }

  // Saves the complete layout (tabs, splits, sidebars, active tab).
  captureLayout() {
    try {
      const l = this.app.workspace.getLayout();
      if (l) this.settings.savedLayout = l;
    } catch (_) { /* ignore */ }
  }

  // On unlock: restore the saved layout; if there is none, reopen the last notes.
  // On unlock: only needed if some view (canvas…) was emptied when locking.
  async restoreLayout() {
    const lay = this.settings.savedLayout;
    if (this.restoringLayout) return;
    if (!lay) return this.loadLayoutDone();
    this.restoringLayout = true;
    if (!lay) return; // tabs and sidebars are still there
    await sleep(600); // let Obsidian notice the decrypted files
    // and for Obsidian to already have the decrypted text of the notes it will open (up to 3 s)
    const open = (this.settings.lastOpenFiles || [])
      .map((p) => this.app.vault.getAbstractFileByPath(p))
      .filter((f) => f && f.extension === 'md');
    for (let t = 0; t < 30 && open.length; t++) {
      let stale = false;
      for (const f of open) {
        try { if ((await this.app.vault.cachedRead(f)).startsWith('%%VAULT-LOCK')) { stale = true; break; } } catch (_) { /* ignore */ }
      }
      if (!stale) break;
      await sleep(100);
    }
    try {
      await this.app.workspace.changeLayout(lay);
      this.log('layout restored' + (this.decryptedAt ? ` (${((Date.now() - this.decryptedAt) / 1000).toFixed(1)} s after decrypting)` : ''));
    } catch (e) {
      this.log('could not restore the layout: ' + e.message);
      await this.reopenFiles(0);
    }
    this.settings.savedLayout = null;
    this.restoringLayout = false;
    this.layoutHeld = false;
    this.loadLayoutDone();
    await this.saveSettings();
  }

  // After decrypting, Obsidian takes a while to process thousands of change events; open notes
  // are reloaded right away (keeping cursor and scroll) instead of waiting for their turn.
  async refreshOpenViews() {
    const items = [];
    this.app.workspace.iterateAllLeaves((leaf) => {
      let st;
      try { st = leaf.getViewState(); } catch (_) { return; }
      const v = leaf.view;
      if (st && st.type === 'markdown' && st.state && typeof st.state.file === 'string' && v && typeof v.setViewData === 'function') {
        items.push([leaf, st.state.file]);
      }
    });
    // The decrypted text is put straight into the editor, without closing or reopening the tab: this
    // way no other plugin (Linter, templates…) reacts to a note change while the editor still had the
    // encrypted text, and saves it back on top of the already decrypted note.
    let n = 0;
    for (const [leaf, rel] of items) {
      try {
        if (!(await this.fsx.exists(rel))) continue;
        const buf = await this.fsx.read(rel);
        if (isEncrypted(buf) || looksInjected(buf.subarray(0, 4096))) continue;
        const text = fromUtf8(buf);
        const v = leaf.view;
        if (typeof v.getViewData === 'function' && v.getViewData() === text) continue;
        v.data = text;
        v.setViewData(text, false);
        n++;
      } catch (e) {
        console.error('[Vault Lock] reload open note', e);
      }
    }
    if (n) this.log(`${n} open note(s) reloaded after decrypting`);
  }

  // 2.1.8: the notes modified most recently (the date Obsidian shows as file.mtime, the one a "recent" base sorts
  // by), taken from what Obsidian already has in memory: nothing is read from disk. Private folders are left out
  // (they stay encrypted when the vault opens).
  rememberRecent() {
    try {
      const files = this.app.vault.getMarkdownFiles();
      const top = files
        .filter((f) => f && f.stat && !inTrash(f.path) && !this.isPrivate(f.path))
        .sort((a, b) => (b.stat.mtime || 0) - (a.stat.mtime || 0))
        .slice(0, RECENT_FIRST)
        .map((f) => f.path);
      if (top.length) this.settings.recentFirst = top;
    } catch (_) { /* the order only makes opening feel faster */ }
  }

  // 2.1.8: the files to decrypt first: the open tabs (and side views such as a base), then the recent notes.
  priorityPaths() {
    return [...new Set([...(this.settings.lastOpenFiles || []), ...(this.settings.recentFirst || [])])];
  }

  // The same files, those of priorityPaths() first (in that order), then the rest as they were.
  firstFiles(files) {
    const rank = new Map(this.priorityPaths().map((p, i) => [p, i]));
    if (!rank.size) return files;
    const first = files.filter((f) => rank.has(f)).sort((a, b) => rank.get(a) - rank.get(b));
    return first.concat(files.filter((f) => !rank.has(f)));
  }

  // After decrypting, Obsidian reads every changed file again and indexes the notes; with thousands of
  // files that takes a while, and tabs and lists stay empty meanwhile. A small banner shows how far it
  // has got. It never blocks anything and goes away by itself: when Obsidian has reported every file
  // (a note once it is indexed, any other file once it is read) and the tabs are back, or when it
  // stops reporting them. Listening starts before decrypting: Obsidian already reads files meanwhile.
  watchObsidianLoad() {
    this.stopLoadBanner('replaced');
    const mc = this.app.metadataCache;
    const byIndex = !!(mc && typeof mc.on === 'function');
    const st = {
      byIndex, read: new Set(), indexed: new Set(), pending: null, total: 0, early: 0, t0: Date.now(), last: 0,
      refs: [], el: null, shownAt: 0, layout: false, timer: null,
    };
    this.loadTrack = st;
    const isNote = (p) => /\.md$/i.test(p);
    const seen = (file, indexed) => {
      const p = file && file.path;
      if (this.loadTrack !== st || !p) return;
      if (!st.pending) { (indexed ? st.indexed : st.read).add(p); return; } // still decrypting
      if (!st.pending.has(p)) return;
      // notes count once Obsidian has indexed them (when it can tell); other files once it has read them
      if (byIndex && isNote(p) !== indexed) return;
      st.pending.delete(p);
      st.last = Date.now();
      if (st.prio && st.prio.delete(p) && !st.prio.size) {
        st.prioAt = st.last;
        this.log(`the open tabs and the ${RECENT_FIRST} most recent notes were ready ${((st.last - st.t0) / 1000).toFixed(1)} s after decrypting`);
      }
      if (!st.pending.size && !st.layout) this.stopLoadBanner('done');
      else if (st.last - st.shownAt >= 100) this.renderLoadBanner(); // updated here too: timers may run late
    };
    const listen = (src, ev, fn) => {
      try { if (src && typeof src.on === 'function') st.refs.push([src, src.on(ev, fn)]); } catch (_) { /* ignore */ }
    };
    listen(this.app.vault, 'modify', (f) => seen(f, false));
    if (byIndex) listen(mc, 'changed', (f) => seen(f, true));
    return st;
  }

  // Decrypting has finished: paths = the files written. opts.layout: the tabs are being restored.
  trackObsidianLoad(paths, opts = {}) {
    let st = this.loadTrack;
    if (!st || st.pending) st = this.watchObsidianLoad(); // nothing was listening while decrypting
    this.decryptedAt = Date.now();
    // hidden files and folders are not part of Obsidian's vault: it never reports them
    const list = (paths || []).filter((p) => !p.split('/').some((seg) => seg.startsWith('.')));
    if (list.length < LOAD_BANNER_MIN || typeof document === 'undefined' || !document.body) return this.stopLoadBanner('small');
    const isNote = (p) => /\.md$/i.test(p);
    st.pending = new Set(list.filter((p) => !(st.byIndex && isNote(p) ? st.indexed.has(p) : st.read.has(p))));
    // 2.1.8: the open tabs and recent notes (decrypted first): how many are ready
    const inList = new Set(list);
    const prio = this.priorityPaths().filter((p) => inList.has(p));
    st.prioTotal = prio.length;
    st.prio = new Set(prio.filter((p) => st.pending.has(p)));
    st.prioAt = st.prio.size ? 0 : Date.now();
    st.read = null;
    st.indexed = null;
    st.total = list.length;
    st.early = list.length - st.pending.size;
    st.t0 = Date.now();
    st.layout = !!opts.layout;
    if (!st.pending.size && !st.layout) return this.stopLoadBanner('done');
    st.timer = setInterval(() => {
      if (this.loadTrack !== st) return;
      const now = Date.now();
      if (now - st.t0 > LOAD_MAX_MS) return this.stopLoadBanner('too long');
      if (st.last ? now - st.last > LOAD_QUIET_MS : now - st.t0 > LOAD_QUIET_FIRST_MS) return this.stopLoadBanner('quiet');
      this.renderLoadBanner();
    }, 250);
    this.renderLoadBanner();
  }

  // The tabs are back (or could not be restored).
  loadLayoutDone() {
    const st = this.loadTrack;
    if (!st || !st.pending || !st.layout) return;
    st.layout = false;
    st.last = Date.now();
    if (!st.pending.size) this.stopLoadBanner('done');
    else this.renderLoadBanner();
  }

  renderLoadBanner() {
    const st = this.loadTrack;
    if (!st || !st.pending) return;
    // 2.1.8: on computers, in the status bar next to the last sync (no banner over the notes); phones have no status bar
    if (this.loadBarEl) return this.renderLoadStatus(st);
    if (!st.el) {
      st.el = document.body.createDiv({ cls: 'vault-lock-loadbar' });
      st.text = st.el.createDiv({ cls: 'vault-lock-loadbar-text' });
      st.bar = st.el.createDiv({ cls: 'vault-lock-progress' });
      st.fill = st.bar.createDiv({ cls: 'vault-lock-progress-fill' });
      st.count = st.el.createDiv({ cls: 'vault-lock-loadbar-count' });
    }
    const done = st.total - st.pending.size;
    if (!st.pending.size) {
      // every file reported: only the tabs are missing
      st.text.setText('Restoring your tabs…');
      st.bar.addClass('is-indeterminate');
      st.fill.style.width = '';
    } else {
      const pct = Math.min(99, Math.floor((done / st.total) * 100)); // 100 % = gone
      st.text.setText(`Obsidian is loading your notes… ${pct} %`);
      st.bar.removeClass('is-indeterminate');
      st.fill.style.width = pct + '%';
    }
    st.count.setText(`${done.toLocaleString()} of ${st.total.toLocaleString()} files`);
    st.shownAt = Date.now();
  }

  // 2.1.8: the progress of Obsidian's loading, in the status bar.
  renderLoadStatus(st) {
    const el = this.loadBarEl;
    const done = st.total - st.pending.size;
    const pct = Math.min(99, Math.floor((done / st.total) * 100)); // 100 % = gone
    const prioReady = st.prioTotal - (st.prio ? st.prio.size : 0);
    let text;
    if (!st.pending.size) text = 'Restoring tabs…';
    else text = `Loading notes ${pct} % · ${done.toLocaleString()}/${st.total.toLocaleString()}` + (st.prioTotal && !st.prio.size ? ' · recent ✓' : '');
    if (el.textContent !== text) el.setText(text);
    el.setAttribute('aria-label',
      `Obsidian is reading and indexing the notes decrypted when opening: ${done.toLocaleString()} of ${st.total.toLocaleString()} files.` +
      (st.prioTotal ? `\nYour open tabs and ${RECENT_FIRST} most recent notes went first: ${prioReady} of ${st.prioTotal} ready.` : '') +
      '\nSearch, links and bases may be incomplete until it finishes.');
    el.style.display = '';
    st.shownAt = Date.now();
  }

  stopLoadBanner(why) {
    const st = this.loadTrack;
    if (!st) return;
    this.loadTrack = null;
    if (st.timer) clearInterval(st.timer);
    for (const [src, ref] of st.refs) {
      try { if (typeof src.offref === 'function') src.offref(ref); } catch (_) { /* ignore */ }
    }
    if (st.el) st.el.remove();
    if (this.loadBarEl) { this.loadBarEl.style.display = 'none'; this.loadBarEl.setText(''); }
    if (!st.pending) return; // decrypting did not finish (error, or locked meanwhile)
    const s = ((Date.now() - st.t0) / 1000).toFixed(1);
    const early = `${st.early} of them already while decrypting`;
    if (why === 'done') this.log(`Obsidian loaded the ${st.total} decrypted file(s) ${s} s after decrypting (${early})`);
    else if (why === 'quiet' || why === 'too long') {
      this.log(`loading banner closed after ${s} s: Obsidian did not report ${st.pending.size} of ${st.total} file(s)` +
        (st.layout ? ' and the tabs were not restored' : '') + ` (${early})` +
        (st.pending.size && st.pending.size <= 5 ? `: ${[...st.pending].join(', ')}` : ''));
    }
  }

  async reopenFiles(delay = 600) {
    if (delay) await sleep(delay);
    const ws = this.app.workspace;
    let empties = [];
    try { empties = ws.getLeavesOfType('empty'); } catch (_) { /* ignore */ }
    let opened = 0;
    for (const p of this.settings.lastOpenFiles || []) {
      const f = this.app.vault.getAbstractFileByPath(p);
      if (!(f instanceof TFile)) continue;
      try {
        await (empties.length ? empties.shift() : ws.getLeaf('tab')).openFile(f);
        opened++;
      } catch (_) { /* ignore */ }
    }
  }

  // ----------------------------------------------------------- lock / unlock
  touch() {
    if (this.status !== 'unlocked' || this.overlay) return;
    const active = this.isMobileLike ? document.visibilityState === 'visible' : document.hasFocus();
    if (active) this.lastActivity = Date.now();
    // you are back after an automatic sync that left questions (new folders…): asked now
    if (active && this.askOnReturn && !this.busy && !this.syncing && !this.asking) {
      this.askOnReturn = false;
      setTimeout(() => this.askPendingQuestions({ sync: true }).catch(() => {}), 300);
    }
  }

  // Two independent timers: encryption ("Automatic encryption") and sync ("Automatic sync").
  // Each one acts once per period of inactivity.
  checkInactivity() {
    const idle = Date.now() - this.lastActivity;
    const m = Number(this.settings.inactivityMinutes);
    if (m > 0 && this.status === 'unlocked' && !this.busy && idle >= m * 60000 && this.idleHandled !== this.lastActivity) {
      if (this.encryptOnIdle()) {
        this.idleHandled = this.lastActivity;
        this.syncIdleHandled = this.lastActivity; // encrypting also syncs
        return;
      }
    }
    const sm = this.syncIdleMinutes();
    if (sm > 0 && this.status === 'unlocked' && this.keys && !this.busy && !this.syncing && this.syncOn() && this.canSync() &&
        idle >= sm * 60000 && this.syncIdleHandled !== this.lastActivity) {
      this.syncIdleHandled = this.lastActivity;
      this.syncOnIdle();
      return;
    }
    // "Quick access": the sync left for later, once its time has come and nothing was touched for a moment
    if (this.deferredSyncAt && Date.now() >= this.deferredSyncAt && idle >= QUICK_SYNC_QUIET &&
        this.status === 'unlocked' && this.keys && !this.busy && !this.syncing && this.syncOn() && this.canSync()) {
      this.deferredSyncAt = null;
      this.runDeferredSync();
    }
  }

  // "Sync after X minutes of inactivity": 0 = off, otherwise at least SYNC_IDLE_MIN minutes.
  syncIdleMinutes() {
    const n = Number(this.settings.syncIdleMinutes);
    if (!(n > 0)) return 0;
    return Math.max(SYNC_IDLE_MIN, Math.round(n));
  }

  // Encryption due to inactivity. It always syncs first-hand (if the sync is on and something changed):
  // afterwards the key is forgotten and nothing can be synced until the password is typed again.
  // Returns whether there was something to encrypt.
  encryptOnIdle() {
    const sync = this.syncOn() && this.isDirty();
    if (this.keys && this.localEncOn()) { this.lock('inactivity', { sync }); return true; }
    if (this.privateOpen) { this.closePrivate('inactivity', { sync }); return true; }
    return false;
  }

  // Sync due to inactivity: only if something changed since the last sync.
  async syncOnIdle() {
    if (!this.isDirty()) return;
    try {
      const t0 = Date.now();
      const r = await this.syncToGitHub();
      this.log(`automatic sync (inactivity) in ${((Date.now() - t0) / 1000).toFixed(1)} s: ${this.syncSummary(r)}`);
      if (r.downloaded || r.deletedLocal || r.conflicts) new Notice('Vault Lock: ' + this.syncSummary(r), 8000);
      this.refreshSettingTab();
    } catch (e) {
      this.log('automatic sync failed: ' + e.message);
      if (!e.repoGone) new Notice('Vault Lock: automatic sync with GitHub failed: ' + e.message, 10000);
    }
  }

  // ------------------------------------------------ changes since the last sync
  // Every change Obsidian reports in the vault bumps changeSeq, except the plugin's own writes
  // (encrypting, decrypting, downloading); a sync that ends with nothing left pending records the
  // value it started with. Unknown at startup: dirty. Only used to skip syncs that would find nothing
  // to upload (inactivity and closing); the sync itself always compares every file.
  // file: what Obsidian reports (a file or folder, with its current stat when it has one).
  markChanged(file) {
    const path = file && file.path;
    const e = path ? this.selfWrites.get(path) : null;
    if (e && Date.now() - e.t < SELF_WRITE_MS) {
      const fst = file.stat;
      // the plugin's own write: same size and date as it left them (unknown yet: assumed so)
      if (!e.st || !fst || (fst.size === e.st.size && Math.abs(fst.mtime - e.st.mtime) < 1000)) return;
    }
    this.changeSeq++;
  }

  noteSelfWrite(rel) {
    if (!rel) return;
    if (SPECIAL.has(rel)) { this.changeSeq++; return; } // internal files: Obsidian reports nothing, and they must be uploaded
    const now = Date.now();
    this.selfWrites.set(rel, { t: now, st: null });
    if (this.selfWrites.size > 20000) {
      for (const [k, v] of this.selfWrites) if (now - v.t >= SELF_WRITE_MS) this.selfWrites.delete(k);
    }
  }

  noteSelfStat(rel, st) {
    const e = this.selfWrites.get(rel);
    if (e && st) e.st = { size: st.size, mtime: st.mtime };
  }

  isDirty() {
    return this.changeSeq !== this.syncedSeq;
  }

  // "Encrypt" button: only encrypts, and only if local encryption is on (or private folders are open).
  async encryptNow() {
    if (this.status === 'unconfigured') {
      new Notice('Vault Lock: first set a password in the plugin settings.');
      return;
    }
    if (this.status !== 'unlocked') return; // already encrypted
    if (!this.localEncOn()) {
      if (this.privateOpen) {
        const e = await this.closePrivate('manual');
        new Notice(e ? 'Vault Lock: ' + e : 'Vault Lock: private folders encrypted on this device.');
        return;
      }
      new Notice(
        this.privateOn()
          ? 'Vault Lock: the private folders are already encrypted.'
          : 'Vault Lock: local encryption is off. Turn it on in Settings → Vault Lock → Local encryption (empty folder list = the whole vault).',
        10000
      );
      return;
    }
    if (!this.keys) return this.needPassword();
    await this.lock('manual', { sync: false });
  }

  // Local encryption or sync need the key and it is not loaded: ask for the password.
  needPassword() {
    this.askingKey = true;
    this.status = 'locked';
    try { if (this.app.setting) this.app.setting.close(); } catch (_) { /* ignore */ }
    this.renderUnlock('Enter your password to be able to encrypt and sync.', true);
  }

  // ------------------------------------------------------------ private folders
  // The repository keeps the list of private folders, so every device treats them the same way
  // (the last device that changes it wins, like the other repository settings).
  // prevOwn: this device's private folders before the change (only those are removed; the ones set on
  // other devices are kept).
  syncPrivateRepo(prevOwn = []) {
    const g = this.settings.github;
    const cur = g.privateFolders || [];
    const next = [...new Set([...cur.filter((f) => !prevOwn.includes(f)), ...this.ownPrivate()])];
    if (next.length === cur.length && next.every((f) => cur.includes(f))) return false;
    g.privateFolders = next;
    this.markRepoConfigChanged();
    return true;
  }

  // Opens (decrypts) the private folders with the password. Returns null or an error message.
  async openPrivate(pw, opts = {}) {
    if (this.status !== 'unlocked') return 'Unlock the vault first.';
    if (this.privateOpen && this.pkeys) return null;
    if (this.busy || this.syncing) return 'Another operation is running. Try again in a moment.';
    if (!pw) return 'Enter the password.';
    const hdr = this.vaultHdr();
    if (!hdr) return 'Private folders need the Argon2id format: Settings → Vault Lock → Password → Upgrade the encryption.';
    this.busy = true;
    let pk = null;
    try {
      const hid = hex(hdr);
      const pv = this.settings.privateVerifier;
      if (pv && pv.id === hid) {
        pk = await derivePrivateKeys(pw, hdr);
        let ok = false;
        try { ok = fromUtf8(await decryptBuffer(pk, fromB64(pv.v))) === VERIFIER_TEXT; } catch (_) { /* wrong */ }
        if (!ok) {
          wipeKeys(pk);
          pk = null;
          return 'Wrong password.';
        }
      } else {
        // first time on this device: the password is checked against the vault's verifier
        const k = await this.verifyPassword(pw);
        if (!k) return 'Wrong password.';
        if (!this.keys) {
          this.keys = k;
          await this.loadToken();
        } else {
          wipeKeys(k);
        }
        pk = await derivePrivateKeys(pw, hdr);
        this.settings.privateVerifier = { id: hid, v: toB64(await encryptBytes(pk, PRIVATE_VERIFIER_PATH, utf8(VERIFIER_TEXT))) };
      }
      if (this.pkeys && this.pkeys !== pk) wipeKeys(this.pkeys);
      this.pkeys = pk;
      this.watchObsidianLoad();
      let res;
      try {
        res = await this.decryptAll(pw, opts.onProgress, { scope: 'private' });
      } catch (e) {
        this.stopLoadBanner('error');
        throw e;
      }
      this.privateOpen = true;
      this.lastActivity = Date.now();
      this.trackObsidianLoad(res.written);
      await this.saveSettings();
      this.log(`private folders opened (${res.failed.length} error(s))`);
      if (res.failed.length) new Notice(`Vault Lock: ${res.failed.length} private file(s) could not be decrypted. Details in the console.`, 15000);
      await this.refreshOpenViews();
      this.restoreInBackground(res.damaged);
      return null;
    } catch (e) {
      console.error('[Vault Lock] open private folders', e);
      if (pk && this.pkeys !== pk) wipeKeys(pk);
      return 'Error: ' + e.message;
    } finally {
      this.busy = false;
      this.updateLockRibbon();
      this.refreshSettingTab();
    }
  }

  // Closes (encrypts) the private folders and forgets their key. opts.inner: called inside another operation.
  async closePrivate(reason = 'manual', opts = {}) {
    if (!this.privateOpen) return null;
    if (this.busy && !opts.inner) return 'Another operation is running. Try again in a moment.';
    if (!opts.inner) this.busy = true;
    try {
      if (this.restoring) { try { await this.restoring; } catch (_) { /* ignore */ } }
      if (this.pkeys) {
        await this.closeFileViews({ remember: false, save: true, capture: 'never', encrypting: true, only: (p) => this.isPrivate(p) });
        const res = await this.encryptAll(null, { only: (rel) => this.isPrivate(rel) });
        if (res.failed.length) new Notice(`Vault Lock: ${res.failed.length} private file(s) could not be encrypted. Details in the console.`, 15000);
        this.log(`private folders closed (${reason})`);
      }
    } finally {
      wipeKeys(this.pkeys);
      this.pkeys = null;
      this.privateOpen = false;
      if (!opts.inner) this.busy = false;
      await this.saveSettings();
      this.updateLockRibbon();
      this.refreshSettingTab();
    }
    if (opts.sync && this.settings.github.syncOnLock && this.canSync()) {
      try {
        const r = await this.syncToGitHub();
        this.log('sync after closing the private folders: ' + this.syncSummary(r));
      } catch (e) {
        if (!e.repoGone) new Notice('Vault Lock: error syncing with GitHub: ' + e.message, 15000);
      }
    }
    return null;
  }

  // "Private folders" changed: the folders added become private (encrypted with the private key, closed)
  // and the ones removed open with the vault again. Needs the password. Returns null or an error message.
  async setPrivateList(pw, next) {
    const s = this.settings;
    if (this.status !== 'unlocked') return 'Unlock the vault first.';
    if (this.busy || this.syncing) return 'Another operation is running. Try again in a moment.';
    if (!this.vaultHdr()) return 'Private folders need the Argon2id format: Settings → Vault Lock → Password → Upgrade the encryption.';
    const bad = next.filter((f) => !VaultLockPlugin.privateAllowed(f, s.encryptFolders, s.excludeEncrypt));
    if (bad.length) return `Not encrypted locally, so it cannot be private: ${bad.join(', ')}. Add it to "Folders encrypted locally" first.`;
    // 1) the private folders that exist now are opened (and the private key loaded) with the password
    if (!(this.privateOpen && this.pkeys)) {
      const e0 = await this.openPrivate(pw);
      if (e0) return e0;
    }
    const prevList = s.privateLocal || [];
    const prevOwn = this.ownPrivate();
    s.privateLocal = next;
    this.syncPrivateRepo(prevOwn);
    // 2) the new list: what it had encrypted is decrypted, then everything private is encrypted again
    if (this.privateOn()) {
      this.privateOpen = false;
      const e = await this.openPrivate(pw);
      if (e) {
        const nextOwn = this.ownPrivate();
        s.privateLocal = prevList;
        this.syncPrivateRepo(nextOwn);
        await this.saveSettings();
        return e;
      }
      await this.closePrivate('private folders changed');
    } else {
      wipeKeys(this.pkeys);
      this.pkeys = null;
      this.privateOpen = false;
    }
    this.checkRememberAllowed();
    await this.saveSettings();
    this.updateLockRibbon();
    this.log(`private folders: ${this.ownPrivate().join(', ') || '(none)'}`);
    return null;
  }

  // This device's private folders stop being private (they are decrypted: open them first).
  async leavePrivate(prevOwn) {
    this.syncPrivateRepo(prevOwn);
    if (this.privateOn() && this.privateOpen) {
      await this.closePrivate('manual'); // the ones set on other devices are encrypted again
    } else {
      wipeKeys(this.pkeys);
      this.pkeys = null;
      this.privateOpen = false;
    }
    this.updateLockRibbon();
  }

  // A private note opened while the private folders are closed: shown read-only and the password is asked.
  onFileOpen(file) {
    if (!file || !file.path || this.status !== 'unlocked' || this.privateOpen || this.overlay) return;
    if (!this.isPrivate(file.path)) return;
    try {
      const ws = this.app.workspace;
      const leaf = typeof ws.getMostRecentLeaf === 'function' ? ws.getMostRecentLeaf() : null;
      const st = leaf && leaf.getViewState();
      if (st && st.type === 'markdown' && st.state && st.state.file === file.path && st.state.mode !== 'preview') {
        leaf.setViewState({ ...st, state: { ...st.state, mode: 'preview' } });
      }
    } catch (_) { /* ignore */ }
    if (this._privAsk && Date.now() - this._privAsk < 5000) return;
    this._privAsk = Date.now();
    this.askOpenPrivate(`"${file.basename || file.path}" is in a private folder and is encrypted. Enter your password to open the private folders.`);
  }

  // A note created or changed in a closed private folder cannot be encrypted (the key is not in memory):
  // it stays unencrypted here and is not synced until the private folders are opened. The user is told.
  async onPrivateChange(f) {
    if (!f || !f.path || this.privateOpen || this.busy || this.status !== 'unlocked' || !this.isPrivate(f.path)) return;
    let buf;
    try { buf = await this.fsx.read(f.path); } catch (_) { return; }
    // changed outside Obsidian (Notepad, the file explorer…) while encrypted: damaged, restored right away
    if (await this.damageOf(f.path, buf)) {
      this.restoreInBackground([f.path]);
      return;
    }
    if (isEncrypted(buf)) return;
    if (this._privWarned && Date.now() - this._privWarned < 60000) return;
    this._privWarned = Date.now();
    new Notice(
      `Vault Lock: "${f.path}" is in a private folder, which is closed. It stays unencrypted on this device and is not synced ` +
        'until you open the private folders with the 🔒 button (and close them again).',
      12000
    );
  }

  // After opening Obsidian: private notes found unencrypted (Obsidian did not close normally, or they
  // were created while the folders were closed).
  async checkPrivateLeftovers() {
    if (!this.privateOn() || this.privateOpen) return 0;
    let n = 0;
    const damaged = [];
    const pid = this.privateId();
    for (const rel of await this.listFiles()) {
      if (!this.isPrivate(rel)) continue;
      try {
        const buf = await this.fsx.read(rel);
        if (await this.damageOf(rel, buf)) {
          damaged.push(rel); // changed outside Obsidian while Obsidian was closed
        } else if (!isEncrypted(buf)) {
          n++;
        } else if (this.backupOn() && !(this.settings.backupShas || {})[rel] && pid && keyIdOf(parseEncrypted(buf)) === pid) {
          await this.backupWrite(rel, buf); // first local backup (refreshed each time it is encrypted again)
        }
      } catch (_) { /* ignore */ }
    }
    await this.saveBackupState();
    if (damaged.length) this.restoreInBackground(damaged);
    if (n) {
      this.log(`${n} private note(s) found unencrypted`);
      new Notice(
        `Vault Lock: ${n} note(s) in your private folders are not encrypted (Obsidian did not close normally, or they were created ` +
          'while the folders were closed). Open the private folders with the 🔒 button and click it again to encrypt them.',
        15000
      );
    }
    return n;
  }

  // Shows the right screen: the password if the notes are encrypted, otherwise none.
  showLockScreen(msg, info) {
    if (this.status === 'locked' && this.rememberedKeys) {
      this.autoUnlockRun = new Promise((r) => setTimeout(() => this.autoUnlock().then(r, r), 0));
      return this.renderBusy('Opening…');
    }
    if (this.status === 'locked') return this.renderUnlock(msg, info);
    this.removeOverlay();
  }

  async lock(reason, opts = {}) {
    if (this.status !== 'unlocked' || this.busy || !this.keys) {
      if (this.status === 'unconfigured' && reason === 'manual') {
        new Notice('Vault Lock: first set a password in the plugin settings.');
      }
      return;
    }
    this.busy = true;
    this.status = 'locking';
    this.stopLoadBanner('locked');
    try { if (this.app.setting) this.app.setting.close(); } catch (_) { /* ignore */ }
    this.renderBusy('Encrypting files…');
    try {
      if (this.restoring) { try { await this.restoring; } catch (_) { /* ignore */ } }
      const tl = Date.now();
      this.rememberRecent(); // 2.1.8 (saved with the settings right below)
      await this.closeFileViews({ remember: true, save: true, capture: 'always', encrypting: true });
      const res = await this.encryptAll((d, t) => this.setBusyText(`Encrypting… ${d}/${t}`, d, t));
      if (res.failed.length) {
        new Notice(`Vault Lock: ${res.failed.length} file(s) could not be encrypted. Details in the console.`, 15000);
      }
      const te = Date.now();
      this.log(`lock (${reason}): encrypted in ${((te - tl) / 1000).toFixed(1)} s`);
      if (opts.sync !== false && this.settings.github.syncOnLock && this.canSync()) {
        try {
          const r = await this.syncToGitHub((t, d, n) => this.setBusyText(t, d, n));
          if (reason !== 'quit') new Notice(this.syncSummary(r));
          this.log(`synced in ${((Date.now() - te) / 1000).toFixed(1)} s: ${this.syncSummary(r)}`);
        } catch (e) {
          console.error('[Vault Lock] sync', e);
          if (!e.repoGone) new Notice('Vault Lock: error syncing with GitHub: ' + e.message, 15000);
        }
      }
    } catch (e) {
      console.error('[Vault Lock] lock', e);
      new Notice('Vault Lock: encryption error: ' + e.message, 15000);
    } finally {
      wipeKeys(this.keys);
      wipeKeys(this.pkeys);
      this.keys = null;
      this.pkeys = null;
      this.privateOpen = false;
      this.token = null;
      this.status = 'locked';
      this.busy = false;
      this.showLockScreen(reason === 'inactivity' ? 'Encrypted due to inactivity.' : '', true);
    }
  }

  async tryUnlock(pw) {
    if (this.busy) return;
    if (!pw) return this.renderUnlock('Enter the password.');
    this.busy = true;
    this.renderBusy('Checking password…');
    try {
      const keys = await this.verifyPassword(pw);
      if (!keys) {
        this.renderUnlock('Wrong password.');
        return;
      }
      // 2.1.7: password typed on the early screen: decrypting waits until Obsidian has finished loading
      if (this.startupRun) {
        this.setBusyText('Obsidian is finishing loading…');
        const tw = Date.now();
        await this.startupRun;
        this.log(`password typed before Obsidian finished loading: waited ${((Date.now() - tw) / 1000).toFixed(1)} s more`);
        this.setBusyText('Opening…');
      }
      this.keys = keys;
      await this.loadToken();
      if (!this.token || !this.settings.github.owner) await this.restoreConfigBackup();
      await this.completeUnlock(pw);
    } catch (e) {
      console.error('[Vault Lock] unlock', e);
      this.abortPending();
      this.renderUnlock('Error: ' + e.message);
    } finally {
      this.busy = false;
    }
  }

  abortPending() {
    wipeKeys(this.keys);
    this.keys = null;
    this.token = null;
  }

  async completeUnlock(pw) {
    // 2.1.1: also here. If the settings could not be read at startup (data.json empty or damaged), Vault Lock
    // starts as not set up and the buttons were never added, even after the password brought the settings back.
    this.addRibbons();
    if (this.settings.github.syncOnUnlock && this.canSync() && (await this.syncNowOrLater())) {
      try {
        const r = await this.syncToGitHub((t, d, n) => this.setBusyText(t, d, n));
        if (r.downloaded || r.deletedLocal || r.conflicts) new Notice(this.syncSummary(r), 8000);
      } catch (e) {
        console.error('[Vault Lock] sync on unlock', e);
        if (!e.repoGone) new Notice('Vault Lock: could not fetch changes from GitHub (' + e.message + '). Opening the local copy.', 12000);
      }
    }
    this.setBusyText('Decrypting files…');
    const td = Date.now();
    this.watchObsidianLoad();
    let res;
    try {
      res = await this.decryptAll(pw, (d, t) => this.setBusyText(`Decrypting… ${d}/${t}`, d, t));
    } catch (e) {
      this.stopLoadBanner('error');
      throw e;
    }
    this.log(`unlocked: ${res.written.length} file(s) decrypted in ${((Date.now() - td) / 1000).toFixed(1)} s`);
    this.status = 'unlocked';
    this.lastActivity = Date.now();
    this.askingKey = false;
    this.showLockScreen();
    this.trackObsidianLoad(res.written, { layout: !!this.settings.savedLayout && !this.restoringLayout });
    if (res.failed.length) {
      new Notice(`Vault Lock: ${res.failed.length} file(s) could not be decrypted. Details in the console.`, 15000);
    }
    try { await this.writeConfigBackup(); } catch (e) { this.log('settings backup not written: ' + e.message); }
    await this.refreshOpenViews();
    this.restoreLayout();
    this.rememberKeysIfAllowed();
    this.leftovers = this.checkPrivateLeftovers().catch(() => 0); // in the background
    this.restoreInBackground(res.damaged);
    this.questionsSoon();
  }

  // Once the vault is open: the questions that wait for you (device name, new folders…), if any.
  questionsSoon() {
    setTimeout(() => {
      this.askPendingQuestions({ sync: true }).catch((e) => console.error('[Vault Lock] questions', e));
    }, QUESTIONS_DELAY);
  }

  async setupPassword(a, b) {
    if (this.busy) return;
    const weak = passwordProblem(a);
    if (weak) return this.renderSetup(weak);
    if (a !== b) return this.renderSetup("The passwords don't match.");
    this.busy = true;
    this.renderBusy('Generating key…');
    try {
      const keys = await newKeys(a);
      this.keys = keys;
      this.settings.salt = toB64(keys.salt);
      this.settings.verifier = await this.newVerifier(keys);
      this.settings.github.tokenEnc = null;
      await this.saveSettings();
      this.status = 'unlocked';
      this.lastActivity = Date.now();
      this.addRibbons();
      this.showLockScreen();
      new Notice('Vault Lock: password set. Local encryption and sync follow their sections in Settings → Vault Lock.', 10000);
      this.refreshSettingTab();
    } catch (e) {
      this.renderSetup('Error: ' + e.message);
    } finally {
      this.busy = false;
    }
  }

  async changePassword(cur, nw, cf) {
    if (this.status !== 'unlocked') return 'Unlock the vault first.';
    if (this.busy || this.syncing) return 'Another operation is running. Try again in a moment.';
    const weak = passwordProblem(nw);
    if (weak) return weak;
    if (nw !== cf) return "The new passwords don't match.";
    let test = null;
    let ok = false;
    try {
      const parsed = parseEncrypted(fromB64(this.settings.verifier));
      test = await deriveKeysFor(cur, parsed);
      ok = fromUtf8(await decryptParsed(test, parsed)) === VERIFIER_TEXT;
    } catch (_) { /* ignore */ }
    wipeKeys(test);
    if (!ok) return 'The current password is wrong.';
    this.busy = true;
    try {
      const wasClosed = this.privateOn() && !this.privateOpen;
      // With sync on, the copy on GitHub is re-encrypted with the new password in the same operation (its
      // names and file list depend on the key): first it gets everything this device has.
      const sync = this.syncOn() && this.canSync();
      if (sync) {
        try {
          await this.syncToGitHub();
        } catch (e) {
          return `Changing the password also re-encrypts the copy on GitHub, and syncing first failed (${e.message}). Nothing was changed.`;
        }
      }
      const res = await this.decryptAll(cur, null, { scope: 'all' }); // the private folders too
      if (res.failed.length || res.damaged.length) {
        const n = res.failed.length + res.damaged.length;
        const dm = res.damaged.length ? ` (${res.damaged.length} damaged: restore them first with "Restore the current note from GitHub")` : '';
        return `${n} file(s) could not be decrypted${dm}, so nothing was changed (details in the console).`;
      }
      const keys = await newKeys(nw);
      let oldPK = null;
      let newPK = null;
      if (this.privateOn()) {
        oldPK = this.pkeys || (await derivePrivateKeys(cur, this.keys.hdr));
        newPK = await derivePrivateKeys(nw, keys.hdr);
        this.pkeys = oldPK; // the private notes are decrypted at this point
        this.privateOpen = true;
      }
      let rk = null;
      if (sync) {
        try {
          rk = await this.rekeyRepository(this.keys, oldPK, keys, newPK);
        } catch (e) {
          this.log('password not changed: the copy on GitHub could not be re-encrypted: ' + e.message);
          wipeKeys(keys);
          wipeKeys(newPK);
          if (wasClosed && this.privateOn()) await this.closePrivate('password not changed', { inner: true });
          return `The copy on GitHub could not be re-encrypted (${e.message}), so the password was not changed.`;
        }
      }
      const old = this.keys;
      this.keys = keys;
      wipeKeys(old);
      this.settings.salt = toB64(keys.salt);
      this.settings.verifier = await this.newVerifier(keys);
      if (this.privateOn()) {
        // the private folders get the key of the new password (they are decrypted at this point)
        if (oldPK !== newPK) wipeKeys(oldPK);
        this.pkeys = newPK;
        this.privateOpen = true;
        this.settings.privateVerifier = { id: hex(keys.hdr), v: toB64(await encryptBytes(this.pkeys, PRIVATE_VERIFIER_PATH, utf8(VERIFIER_TEXT))) };
      } else {
        this.settings.privateVerifier = null;
      }
      if (rk) {
        const g = this.settings.github;
        Object.assign(g, { syncedShas: rk.newBase, lastCommit: rk.head, repoId: rk.repoId, repoSeq: 1, manifestSha: rk.manifestSha });
        g.lastUp = { t: Date.now(), d: g.deviceId || '', seq: 1, me: true };
        g.syncedRepo = this.repoIdent();
        g.lastSync = new Date().toISOString();
      }
      if (this.token) await this.setToken(this.token);
      // the sha cache was computed with the previous key
      this.settings.shaCache = {};
      await this.clearBackups(); // made with the old password: rebuilt with the new one when encrypting
      await this.saveSettings();
      this.rememberKeysIfAllowed();
      if (wasClosed && this.privateOpen) await this.closePrivate('password changed', { inner: true });
    } finally {
      this.busy = false;
    }
    return null;
  }

  // A new password: the repository is rewritten with the new key in one commit (every file under its new
  // name, a new file list) before anything changes on this device. Files that are exactly as last synced
  // are taken from here; the rest (for example folders that are not on this device) are downloaded and
  // re-encrypted. Files encrypted with yet another key are kept as they are. Returns the new sync state.
  async rekeyRepository(oldK, oldPK, newK, newPK) {
    const g = this.settings.github;
    const R = this.repoPath();
    const branch = (g.branch || 'main').trim();
    const st = await this.readRemoteOrGone(R, branch);
    const man = st.manifest;
    // 2.1.5: the devices table on GitHub too (a device that joined since the sync counts for listZipOk, and stays)
    if (st.rcfg) g.devices = VaultLockPlugin.mergeDevices(g.devices || {}, st.rcfg.devices || {});
    const base = g.syncedShas || {};
    const pick = (pp) => (keyIdOf(pp) === oldK.id ? oldK : oldPK && keyIdOf(pp) === oldPK.id ? oldPK : null);
    const files = new Map();
    const newBase = {};
    const kept = [];
    let cur = st.baseTree;
    let batch = [];
    let size = 0;
    const flush = async () => {
      if (!batch.length) return;
      const r = await this.ghOk('POST', `${R}/git/trees`, cur ? { base_tree: cur, tree: batch } : { tree: batch });
      cur = r.sha;
      batch = [];
      size = 0;
    };
    for (const e of man ? man.files.values() : []) {
      let plain = null;
      let priv = this.isPrivate(e.p);
      let fromHere = false;
      const b = base[e.p];
      if (b && b.r === e.s) {
        try {
          const loc = await this.ghBytes(e.p, true);
          if (loc && (await gitBlobSha(loc)) === b.l) {
            const raw = await this.fsx.read(e.p);
            if (isEncrypted(raw)) {
              const pp = parseEncrypted(raw);
              const k = pick(pp);
              if (k) { plain = await decryptParsed(k, pp); priv = k === oldPK; }
            } else {
              plain = raw;
            }
            fromHere = plain !== null;
          }
        } catch (_) { plain = null; } // downloaded instead
      }
      let entry;
      let s;
      if (plain === null) {
        const blob = await this.downloadBlob(R, e.s);
        const pp = parseEncrypted(blob);
        const k = pick(pp);
        if (k) {
          plain = await decryptParsed(k, pp);
          if (!(await pathTagOk(k, e.p, pp, plain))) throw new Error(`${e.p} on GitHub belongs to another file`);
          priv = k === oldPK;
        }
      }
      const nm = await remoteNameOf(newK, e.p);
      if (plain === null) {
        // encrypted with yet another key: kept as it is (it could not be read before either)
        kept.push(e.p);
        s = e.s;
        entry = { path: nm, mode: '100644', type: 'blob', sha: e.s };
      } else {
        const enc = ghPad(await encryptBytes(priv && newPK ? newPK : newK, e.p, plain));
        s = await gitBlobSha(enc);
        if (enc.length > INLINE_MAX) {
          const bl = await this.ghOk('POST', `${R}/git/blobs`, { content: toB64(enc), encoding: 'base64' });
          entry = { path: nm, mode: '100644', type: 'blob', sha: bl.sha };
        } else {
          entry = { path: nm, mode: '100644', type: 'blob', content: fromUtf8(enc) };
          size += enc.length;
        }
        if (fromHere) newBase[e.p] = { l: s, r: s, e: true };
      }
      batch.push(entry);
      const dated = e.m > 0 && e.h && e.s.startsWith(e.h);
      files.set(nm, { p: e.p, s, m: dated ? e.m : 0, h: dated ? s.slice(0, IDX_HLEN) : '', c: dated ? e.c : 0 });
      if (size >= BATCH_BYTES || batch.length >= BATCH_ENTRIES) await flush();
    }
    // the old names (and anything the list does not describe) go away
    for (const n of man ? man.files.keys() : []) if (!files.has(n)) batch.push({ path: n, mode: '100644', type: 'blob', sha: null });
    for (const t of st.tamper) if (!t.path && !files.has(t.name)) batch.push({ path: t.name, mode: '100644', type: 'blob', sha: null });
    // the copy of Obsidian's settings (2.1), re-encrypted with the new key too
    if (st.settingsIndexSha) {
      try {
        const se = await this.rekeySettings(R, st.baseTree, oldK, newK);
        if (se) batch.push(se);
      } catch (e) {
        this.log(`password changed: the copy of Obsidian's settings on GitHub could not be re-encrypted (upload it again): ${e.message}`);
      }
    }
    if (st.hasInit) batch.push({ path: INIT_FILE, mode: '100644', type: 'blob', sha: null });
    await flush();
    const fin = await this.listVaultTree(R, cur);
    const got = new Map((fin.tree || []).filter((t) => t.type === 'blob').map((t) => [t.path, t.sha]));
    for (const [nm, e] of files) if (got.get(nm) !== e.s) throw new Error(`GitHub stored ${e.p} differently than expected`);
    const repoId = hex(randomBytes(16));
    const enc = ghPad(await encryptBytes(newK, MANIFEST_FILE, await manifestPlain(repoId, 1, this.cfgForManifest(), files, this.listZipOk(), this.listByMe())));
    const t2 = await this.ghOk('POST', `${R}/git/trees`, cur ? { base_tree: cur, tree: [await this.manifestEntry(R, enc)] } : { tree: [await this.manifestEntry(R, enc)] });
    const nc = await this.ghOk('POST', `${R}/git/commits`, { message: this.commitMessage(), tree: t2.sha, parents: st.headSha ? [st.headSha] : [] });
    const bp = branch.split('/').map(encodeURIComponent).join('/');
    const r = await this.gh('PATCH', `${R}/git/refs/heads/${bp}`, { sha: nc.sha, force: false });
    if (r.status < 200 || r.status >= 300) throw new Error('another device synced at the same time; try again');
    if (kept.length) this.log(`password changed: ${kept.length} file(s) on GitHub encrypted with another key were kept as they are: ${kept.join(', ')}`);
    this.log(`password changed: the copy on GitHub was re-encrypted (${files.size} file(s))`);
    return { newBase, repoId, manifestSha: await gitBlobSha(enc), head: nc.sha };
  }

  async disableProtection() {
    if (this.status !== 'unlocked') return 'Unlock the vault first.';
    if (this.privateOn() && !this.privateOpen) return 'Open the private folders with the 🔒 button first.';
    if (this.privateOpen) {
      // the private folders stay decrypted
      this.settings.privateLocal = [];
      this.settings.github.privateFolders = [];
      wipeKeys(this.pkeys);
      this.pkeys = null;
      this.privateOpen = false;
    }
    if (await this.hasEncryptedFiles(false, true)) {
      return 'Some encrypted files could not be decrypted. Check the console before disabling.';
    }
    await this.fsx.remove(CFG_FILE);
    await this.clearBackups();
    wipeKeys(this.keys);
    this.keys = null;
    this.token = null;
    this.settings.salt = null;
    this.settings.verifier = null;
    this.settings.github.tokenEnc = null;
    this.settings.rememberKey = false;
    this.settings.localEncrypt = false;
    this.settings.github.enabled = false;
    this.forgetRememberedKey();
    this.status = 'unconfigured';
    await this.saveSettings();
    this.removeRibbons();
    return null;
  }

  // ------------------------------------------------------------- lock screen
  ensureOverlay() {
    if (!this.overlay) this.overlay = document.body.createDiv({ cls: 'vault-lock-overlay' });
    return this.overlay;
  }

  overlayBox() {
    const el = this.ensureOverlay();
    el.empty();
    this.busyText = null;
    this.busyBar = null;
    this.busyFill = null;
    this.overlaySubmit = null;
    return el.createDiv({ cls: 'vault-lock-box' });
  }

  removeOverlay() {
    if (this.overlay) this.overlay.remove();
    this.overlay = null;
    this.overlaySubmit = null;
    this.busyText = null;
    this.markReady();
  }

  renderBusy(text) {
    const box = this.overlayBox();
    box.createDiv({ cls: 'vault-lock-icon', text: '🔐' });
    box.createEl('h2', { text: 'Vault Lock' });
    this.busyText = box.createEl('p', { cls: 'vault-lock-info', text });
    this.busyBar = box.createDiv({ cls: 'vault-lock-progress is-indeterminate' });
    this.busyFill = this.busyBar.createDiv({ cls: 'vault-lock-progress-fill' });
  }

  // Waiting screen text and progress bar (no total = animated bar).
  setBusyText(t, done, total) {
    if (this.busyText) this.busyText.setText(t);
    if (!this.busyBar || !this.busyFill) return;
    if (total > 0) {
      this.busyBar.removeClass('is-indeterminate');
      this.busyFill.style.width = Math.min(100, Math.round((done / total) * 100)) + '%';
    } else {
      this.busyBar.addClass('is-indeterminate');
      this.busyFill.style.width = '';
    }
  }

  renderUnlock(msg, info) {
    const box = this.overlayBox();
    box.createDiv({ cls: 'vault-lock-icon', text: '🔒' });
    box.createEl('h2', { text: this.askingKey ? 'Password needed' : 'Vault encrypted' });
    box.createEl('p', { cls: 'vault-lock-info', text: 'Enter your password to decrypt the files.' });
    const input = box.createEl('input', { attr: { type: 'password', placeholder: 'Password' } });
    box.createEl('p', { cls: info ? 'vault-lock-info' : 'vault-lock-error', text: msg || '' });
    const btns = box.createDiv({ cls: 'vault-lock-buttons' });
    const ok = btns.createEl('button', { cls: 'mod-cta', text: 'Unlock' });
    if (!this.isMobileLike && !this.askingKey) {
      // 2.1.4: Obsidian opens the last vault used; from here you can still go to another one
      const other = btns.createEl('button', { text: 'Open another vault' });
      other.addEventListener('click', () => this.openVaultManager());
    }
    if (!this.isMobileLike) {
      const close = btns.createEl('button', { text: 'Close Obsidian' });
      close.addEventListener('click', () => window.close());
    }
    box.createEl('p', { cls: 'vault-lock-info', text: 'Changed the password on another device?' });
    const reclone = box.createEl('button', { text: 'Reconnect to GitHub' });
    if (this.askingKey) {
      const cancel = btns.createEl('button', { text: 'Cancel' });
      cancel.addEventListener('click', () => {
        this.askingKey = false;
        this.status = 'unlocked';
        this.showLockScreen();
      });
    }
    const submit = () => this.tryUnlock(input.value);
    ok.addEventListener('click', submit);
    reclone.addEventListener('click', () => this.renderClone());
    this.overlaySubmit = submit;
    setTimeout(() => input.focus(), 50);
  }

  renderSetup(msg) {
    const box = this.overlayBox();
    box.createDiv({ cls: 'vault-lock-icon', text: '🔒' });
    box.createEl('h2', { text: 'Protect this vault' });
    box.createEl('p', {
      cls: 'vault-lock-warning',
      text: 'Already used Vault Lock with this vault (here or on another device) and have the copy on GitHub? Do NOT create a new password: click "Download vault from GitHub" with your usual password.',
    });
    const cloneTop = box.createEl('button', { cls: 'mod-cta', text: '⬇️ Download vault from GitHub' });
    cloneTop.addEventListener('click', () => this.renderClone());
    box.createEl('h3', { text: 'Protect for the first time' });
    box.createEl('p', {
      cls: 'vault-lock-info',
      text: `Choose a password: at least ${MIN_PW} characters, or (better) a passphrase of 4–5 random words. It protects everything, including the copy on GitHub.`,
    });
    const a = box.createEl('input', { attr: { type: 'password', placeholder: 'Password' } });
    const b = box.createEl('input', { attr: { type: 'password', placeholder: 'Repeat the password' } });
    box.createEl('p', {
      cls: 'vault-lock-warning',
      text: '⚠️ The password is not stored anywhere and cannot be recovered. If you forget it, you lose access to your notes. Back up the vault before enabling protection.',
    });
    box.createEl('p', { cls: 'vault-lock-error', text: msg || '' });
    const btns = box.createDiv({ cls: 'vault-lock-buttons' });
    const ok = btns.createEl('button', { text: 'Set password' });
    const later = btns.createEl('button', { text: 'Cancel' });
    const submit = () => this.setupPassword(a.value, b.value);
    ok.addEventListener('click', submit);
    later.addEventListener('click', () => { this.removeOverlay(); this.refreshSettingTab(); });
    box.createEl('p', {
      cls: 'vault-lock-info',
      text: 'Until a password is set, Vault Lock encrypts and syncs nothing. You can set it later in Settings → Vault Lock → Password.',
    });
    this.overlaySubmit = submit;
    setTimeout(() => a.focus(), 50);
  }

  renderClone(msg, prefill) {
    const g = this.settings.github;
    const f = prefill || { owner: g.owner, repo: g.repo, branch: g.branch || 'main' };
    const box = this.overlayBox();
    box.createDiv({ cls: 'vault-lock-icon', text: '⬇️' });
    box.createEl('h2', { text: 'Download vault from GitHub' });
    box.createEl('p', {
      cls: 'vault-lock-info',
      text: 'Downloads the encrypted copy, decrypts it with your password and keeps this device in sync.',
    });
    const mk = (ph, val, type) => {
      const el = box.createEl('input', { attr: { type: type || 'text', placeholder: ph, autocapitalize: 'off', autocorrect: 'off' } });
      el.value = val || '';
      return el;
    };
    const owner = mk('GitHub user or organization', f.owner);
    const repo = mk('Repository', f.repo);
    const branch = mk('Branch (main)', f.branch);
    const token = mk('Access token (github_pat_…)', f.token, 'password');
    const pw = mk('Vault password', '', 'password');
    box.createEl('p', { cls: 'vault-lock-error', text: msg || '' });
    const btns = box.createDiv({ cls: 'vault-lock-buttons' });
    const ok = btns.createEl('button', { cls: 'mod-cta', text: 'Download and unlock' });
    const back = btns.createEl('button', { text: 'Back' });
    const submit = () =>
      this.cloneFromGitHub({ owner: owner.value, repo: repo.value, branch: branch.value, token: token.value, password: pw.value });
    ok.addEventListener('click', submit);
    back.addEventListener('click', () => (this.status === 'locked' ? this.renderUnlock() : this.renderSetup()));
    this.overlaySubmit = submit;
    setTimeout(() => (owner.value ? pw : owner).focus(), 50);
  }

  // ----------------------------------------------------------------- GitHub
  canSync() {
    const g = this.settings.github;
    return !!(g.enabled && g.owner.trim() && g.repo.trim() && this.token);
  }

  repoPath() {
    const g = this.settings.github;
    return `/repos/${encodeURIComponent(g.owner.trim())}/${encodeURIComponent(g.repo.trim())}`;
  }

  async gh(method, path, body) {
    const res = await requestUrl({
      url: 'https://api.github.com' + path,
      method,
      headers: {
        Authorization: 'Bearer ' + this.token,
        Accept: 'application/vnd.github+json',
        'X-GitHub-Api-Version': '2022-11-28',
        'Content-Type': 'application/json',
        ...(method === 'GET' && !/\/git\/(blobs|trees|commits)\//.test(path)
          ? { 'Cache-Control': 'no-cache', Pragma: 'no-cache' } // GitHub caches for 60 s: the branch must be read fresh
          : {}),
      },
      body: body !== undefined ? JSON.stringify(body) : undefined,
      throw: false,
    });
    let json = null;
    try { json = res.json; } catch (_) { /* no JSON */ }
    return { status: res.status, json };
  }

  async ghOk(method, path, body) {
    const r = await this.gh(method, path, body);
    if (r.status < 200 || r.status >= 300) {
      const e = new Error(`GitHub ${r.status}: ${(r.json && r.json.message) || 'error'}`);
      e.status = r.status;
      throw e;
    }
    return r.json;
  }

  async getHead(R, branch) {
    const b = branch.split('/').map(encodeURIComponent).join('/');
    const r = await this.gh('GET', `${R}/git/ref/heads/${b}`);
    if (r.status === 200 && r.json && r.json.object) return r.json.object.sha;
    if (r.status === 404 || r.status === 409) return null;
    throw new Error(`GitHub ${r.status}: ${(r.json && r.json.message) || 'error'}`);
  }

  async ensureBranch(R, branch) {
    let head = await this.getHead(R, branch);
    if (head) return head;
    const ri = await this.gh('GET', R);
    if (ri.status === 404) {
      const g = this.settings.github;
      const e = new Error(
        `The repository ${g.owner}/${g.repo} no longer exists on GitHub (or the token no longer has access). ` +
          'Sync has been turned off on this device. Set up a new repository in Settings → Vault Lock and turn it back on.'
      );
      e.repoGone = true;
      throw e;
    }
    if (ri.status < 200 || ri.status >= 300) throw new Error(`GitHub ${ri.status}: ${(ri.json && ri.json.message) || 'error'}`);
    const info = ri.json;
    const def = info.default_branch;
    if (def && def !== branch) {
      const defHead = await this.getHead(R, def);
      if (defHead) {
        await this.ghOk('POST', `${R}/git/refs`, { ref: `refs/heads/${branch}`, sha: defHead });
        return defHead;
      }
    }
    await this.ghOk('PUT', `${R}/contents/${INIT_FILE}`, {
      message: 'Initialize repository (Vault Lock)',
      content: toB64(utf8('Repository initialized by Vault Lock\n')),
      branch,
    });
    head = await this.getHead(R, branch);
    if (!head) throw new Error('Could not initialize branch ' + branch);
    return head;
  }

  // The file as it is uploaded to GitHub: encrypted (enc) or unencrypted.
  // A damaged encrypted note (its encrypted text was changed) is never uploaded: it throws an error with
  // .damaged, the sync leaves the file alone and then restores the last good copy from GitHub.
  async readForSync(rel, enc) {
    const buf = await this.fsx.read(rel);
    const priv = this.isPrivate(rel);
    if (isEncrypted(buf)) {
      let parsed = null;
      try { parsed = parseEncrypted(buf); } catch (_) { /* damaged */ }
      const k = parsed && this.keyForParsed(parsed);
      if (!k && parsed && strictCipherBody(buf)) {
        // another key, or the private key with the private folders closed: as it is (it cannot be checked here)
        if (enc || priv) return buf;
        throw new Error('encrypted with another key');
      }
      let plain = null;
      if (k) {
        try { plain = await decryptParsed(k, parsed); } catch (_) { /* damaged */ }
      }
      if (plain === null) throw damagedError(rel, 'its encrypted text was changed, so it cannot be decrypted');
      if (!(enc || priv)) return plain;
      // Encrypted for another path (moved while encrypted, e.g. from the file explorer), in the old
      // format, or a private note still with the vault key: uploaded re-encrypted, so it passes the check.
      const want = priv ? this.pkeys : this.keys; // the key this path is uploaded with
      if (!want) return buf; // private note with the folders closed: as it is
      if (k === want && (await pathTagOk(k, rel, parsed, plain))) return buf;
      return encryptBytes(want, rel, plain);
    }
    const why = await this.damageOf(rel, buf);
    if (why) throw damagedError(rel, why);
    if (enc || priv) {
      if (SPECIAL.has(rel)) return null;
      const want = priv ? this.pkeys : this.keys;
      return want ? encryptBytes(want, rel, buf) : null; // null + private: waits until the folders are opened
    }
    return buf;
  }

  // Why a file that arrives from GitHub must not be applied (null = it is fine). It must be encrypted,
  // authenticate AND belong to its path.
  async remoteProblem(rel, blob, remoteEnc) {
    if (!remoteEnc) return 'not encrypted, although it should be';
    if (!this.keys) return null;
    let parsed;
    try { parsed = parseEncrypted(blob); } catch (_) { return 'damaged encrypted file'; }
    if (parsed.v === 2 && keyIdOf(parsed) === this.privateId()) {
      // private note: checked only with the private folders open (closed, it is kept encrypted as it comes
      // and checked when they are opened)
      if (!this.pkeys) return null;
      let pp;
      try { pp = await decryptParsed(this.pkeys, parsed); } catch (_) { return 'modified or damaged (authentication failed)'; }
      if (!(await pathTagOk(this.pkeys, rel, parsed, pp))) return 'belongs to another file (moved or swapped on GitHub)';
      return null;
    }
    if (parsed.v !== 2 || keyIdOf(parsed) !== this.keys.id) {
      // Made with THIS key and only the header changed? Then it was altered on GitHub.
      if (parsed.v === 2) {
        try { await decryptParsed(this.keys, { ...parsed, hdr: this.keys.hdr }); return 'modified on GitHub (altered header)'; } catch (_) { /* another key */ }
      }
      return OTHER_KEY;
    }
    let plain;
    try { plain = await decryptParsed(this.keys, parsed); } catch (_) { return 'modified or damaged (authentication failed)'; }
    if (!(await pathTagOk(this.keys, rel, parsed, plain))) return 'belongs to another file (moved or swapped on GitHub)';
    return null;
  }

  // Internal files on GitHub (date index, repository settings): decrypted and checked against their path.
  async decryptRemoteInternal(rel, buf) {
    const parsed = parseEncrypted(buf);
    const plain = await decryptParsed(this.keys, parsed);
    if (parsed.v === 2 && !(await pathTagOk(this.keys, rel, parsed, plain))) throw new Error(rel + ' belongs to another file');
    return plain;
  }

  reportSuspicious(list, healed) {
    if (!list.length) return;
    const all = [...list].sort((a, b) => (b[1] === OTHER_KEY) - (a[1] === OTHER_KEY)).map(([p, why]) => `${p} (${why})`);
    this.log(`SECURITY: ${list.length} file(s) from GitHub not applied: ${all.join('; ')}`);
    new Notice(
      `Vault Lock: ${list.length} file(s) from GitHub did not pass the security check and were NOT applied: ` +
        `${all.slice(0, 5).join('; ')}${list.length > 5 ? '…' : ''}. ` +
        (healed ? `This device's version was uploaded in place of ${healed} of them. ` : '') +
        'If you did not cause this, someone may have changed your repository: review its history on GitHub and the close log.',
      0
    );
  }

  reportIgnored(list) {
    if (!list || !list.length) return;
    const key = list.join('\n');
    if (this._ignoredKey === key) return; // once per session for the same list
    this._ignoredKey = key;
    this.log(`ignored on GitHub (name not safe on this device): ${list.join(', ')}`);
    new Notice(
      `Vault Lock: ${list.length} file(s) on GitHub were ignored because their name is not safe on this device ` +
        '(ending in a dot or a space, a reserved Windows name, an Obsidian-forbidden character, or the same name with different capitals): ' +
        `${list.slice(0, 5).join(', ')}${list.length > 5 ? '…' : ''}. Rename them on the device that created them.`,
      20000
    );
  }

  // 2.1.16: is this file too large to upload? st: its size and date on this device.
  async tooBigToUpload(rel, st) {
    if (!st) return false;
    if (this.bigRefused && this.bigRefused.get(rel) === st.size) return true; // GitHub already refused it in this session
    const max = (Number(this.settings.maxUploadMB) || 0) * 1048576;
    if (!max || st.size <= max) return false;
    // a file encrypted on this device takes a third more than its content, and is not encrypted again to upload it
    if (st.size * 0.75 <= max) {
      try { if (isEncrypted(await this.fsx.read(rel))) return false; } catch (_) { /* counted as it is */ }
    }
    return true;
  }

  // Said when the list changes, not on every sync.
  reportTooBig(big) {
    const g = this.settings.github;
    const list = [...big].map(([p, s]) => ({ p, s })).sort((a, b) => (a.p < b.p ? -1 : 1));
    const key = (l) => l.map((x) => `${x.p}:${x.s}`).join('\n');
    const before = key(g.heldBig || []);
    g.heldBig = list;
    if (!list.length || key(list) === before) return;
    const names = list.map((x) => `${x.p} (${sizeText(x.s)})`);
    this.log(`too large for GitHub, not uploaded: ${names.join(', ')}`);
    new Notice(
      `Vault Lock: ${list.length} file(s) not uploaded because they are too large: ${names.slice(0, 5).join(', ')}${list.length > 5 ? '…' : ''}. ` +
        'They stay on this device and everything else is synced. The limit is in Settings → Vault Lock → Sync with GitHub.',
      15000
    );
  }

  // A public repository lets anyone download the encrypted copy (and try passwords on it at leisure):
  // sync stops.
  async checkRepoVisibility(R) {
    if (this._visOk === R) return;
    const r = await this.gh('GET', R);
    if (r.status < 200 || r.status >= 300 || !r.json) return; // 404 and others: handled when reading the branch
    if (r.json.private === false) {
      throw new Error(
        `The repository ${r.json.full_name || ''} is PUBLIC: anyone can download the encrypted copy of your vault. ` +
          'Nothing was synced. Make it private on GitHub (Settings → General → Danger Zone → Change visibility) and sync again.'
      );
    }
    this._visOk = R;
  }

  // Removed here because it was deleted on another device: encrypted first (see encryptBeforeRemoving),
  // then to the system trash on the computer and to
  // Obsidian's trash (.trash, never synced) on mobile, so it can be brought back. opts.rule: removed by
  // a folder rule (it stays on GitHub or on its device): on mobile it is deleted, so it does not stay here.
  async removeLocal(p, opts = {}) {
    const a = this.app.vault.adapter;
    await this.encryptBeforeRemoving(p);
    if (!SPECIAL.has(p) && a) {
      if (this.fsx.isNode && typeof a.trashSystem === 'function') {
        try {
          if (await a.trashSystem(p)) return;
        } catch (e) {
          this.log(`system trash not available for ${p}: ${e.message}`);
        }
      }
      if (!opts.rule && typeof a.trashLocal === 'function') {
        try {
          await a.trashLocal(p);
          return;
        } catch (e) {
          this.log(`could not move ${p} to ${TRASH_DIR}: ${e.message}`);
        }
      }
    }
    await this.fsx.remove(p);
  }

  // ------------------------------------------------------------------ trash
  // What the plugin removes never leaves the vault unencrypted. Before it sends a file to the trash
  // (the Windows Recycle Bin, Obsidian's .trash) or deletes it, it is encrypted where it is. The trash
  // then keeps the encrypted text, and so does the disk once the trash is emptied. Only the plugin's
  // own removals: folder rules, files deleted on another device, identical conflict copies. What you
  // delete in Obsidian is left to Obsidian. Names and folders are not encrypted (as in the vault).
  // Returns 1 if the file could not be encrypted (vault locked, error): it is removed anyway.
  async encryptBeforeRemoving(rel) {
    if (!this.fsx || !rel || SPECIAL.has(rel)) return 0;
    try {
      if (!(await this.fsx.exists(rel))) return 0;
      const buf = await this.fsx.read(rel);
      if (isEncrypted(buf)) return 0;
      const k = this.keyFor(rel) || this.keys;
      if (!k) {
        this.log(`${rel} removed as it was: the vault is locked, so it could not be encrypted first`);
        return 1;
      }
      await this.fsx.write(rel, await encryptBytes(k, rel, buf), true);
      return 0;
    } catch (e) {
      this.log(`could not encrypt ${rel} before removing it: ${e.message}`);
      return 1;
    }
  }

  // A file that comes back encrypted while the vault is open (restored from the trash, copied from a
  // backup) is decrypted like the rest. Private folders closed, another password or damaged: left as is.
  // 2.1.15: one file at a time (a sync that downloads hundreds of files read them all again at once), and never
  // the ones the plugin itself has just written.
  decryptRestored(f) {
    if (!f || !f.path || f.children || this.status !== 'unlocked' || !this.keys) return Promise.resolve();
    const sw = this.selfWrites.get(f.path);
    if (sw && Date.now() - sw.t < SELF_WRITE_MS) return Promise.resolve();
    const run = (this.restoredRun || Promise.resolve()).catch(() => {}).then(() => this.decryptRestoredNow(f));
    this.restoredRun = run;
    return run;
  }

  async decryptRestoredNow(f) {
    if (this.status !== 'unlocked' || !this.keys) return;
    const rel = f.path;
    if (SPECIAL.has(rel) || rel.split('/').some((seg) => seg.startsWith('.'))) return;
    if (this.isPrivate(rel) && !this.privateOpen) return;
    await sleep(300); // a copy may still be being written
    if (this.status !== 'unlocked' || this.busy || !(await this.fsx.exists(rel))) return;
    const buf = await this.fsx.read(rel);
    if (!isEncrypted(buf)) return;
    let parsed = null;
    try { parsed = parseEncrypted(buf); } catch (_) { return; }
    const k = this.keyForParsed(parsed);
    if (!k) return;
    let plain;
    try { plain = await decryptParsed(k, parsed); } catch (_) { return; }
    const now = await this.fsx.read(rel);
    if (!bytesEqual(now, buf)) return; // changed meanwhile
    await this.fsx.write(rel, plain, true);
    this.log(`${rel} came back encrypted (e.g. restored from the trash): decrypted`);
  }

  // Times Argon2id with the default parameters on this device.
  async measureKdf() {
    const n = new Notice('Vault Lock: measuring the key derivation…', 0);
    try {
      await sleep(50);
      const impl = await argon2SelfTest();
      const k = ARGON2_DEFAULT;
      const times = [];
      for (let i = 0; i < 3; i++) {
        const t0 = performance.now();
        const out = await argon2id({ pwd: randomBytes(16), salt: randomBytes(16), t: k.t, m: k.m, p: k.p, outLen: 64 });
        times.push(performance.now() - t0);
        out.fill(0);
      }
      const best = Math.round(Math.min(...times));
      this.log(`Argon2id ${k.m / 1024} MiB t=${k.t}: ${times.map((x) => Math.round(x)).join(' / ')} ms (${impl})`);
      n.setMessage(
        `Vault Lock: Argon2id (${k.m / 1024} MiB, ${k.t} passes) takes ${best} ms on this device ` +
          `(${impl === 'wasm' ? 'WebAssembly' : 'JavaScript, slower'}). It is added to opening Obsidian only when you type the password.`
      );
    } catch (e) {
      n.setMessage('Vault Lock: could not measure the key derivation: ' + e.message);
    }
    setTimeout(() => n.hide(), 20000);
    return null;
  }

  // Can a path that comes from GitHub be written here? Besides "..", absolute paths and the
  // configuration folder, it rejects names that Windows or macOS would map onto ANOTHER file:
  // ".OBSIDIAN/…" or ".obsidian./…" would land inside .obsidian (case-insensitive file systems; Windows
  // drops a final dot or space), plus Windows device names (CON, NUL…), 8.3 short names of the top
  // folder and characters that Obsidian itself does not allow in file names.
  safeRemotePath(p) {
    if (!p || typeof p !== 'string' || p.length > 1000) return false;
    if (p.startsWith('/') || p.includes('\\') || p.includes(':')) return false;
    if (/[\u0000-\u001f\u007f<>"|?*]/.test(p)) return false;
    const segs = p.split('/');
    if (segs.some((s) => s === '' || s === '.' || s === '..')) return false;
    if (segs.some((s) => /[. ]$/.test(s) || /^(con|prn|aux|nul|com[0-9]|lpt[0-9])(\..*)?$/i.test(s))) return false;
    const top = segs[0].toLowerCase();
    for (const d of this.skipTop()) if (top === String(d).toLowerCase()) return false;
    if (/~\d/.test(segs[0])) return false;
    if (p === INIT_FILE || p === IDX_FILE || p === REPO_FILE || p === MANIFEST_FILE || p.endsWith(TMP_EXT)) return false;
    return true;
  }

  conflictName(rel) {
    const d = new Date();
    const tag = ` (conflict ${d.getFullYear()}-${pad2(d.getMonth() + 1)}-${pad2(d.getDate())} ${pad2(d.getHours())}${pad2(d.getMinutes())})`;
    const slash = rel.lastIndexOf('/');
    const dot = rel.lastIndexOf('.');
    return dot > slash + 1 ? rel.slice(0, dot) + tag + rel.slice(dot) : rel + tag;
  }

  async downloadBlob(R, sha) {
    const b = await this.ghOk('GET', `${R}/git/blobs/${sha}`);
    return fromB64(b.content || '');
  }

  // Writes a file downloaded from GitHub (encrypted or not) in this device's format. Returns the sha
  // of the file in the format it has on GitHub (that is what the next sync compares).
  // srcPath: the path the file has on GitHub (a conflict copy is written under another name).
  // opts.mtime: date to give it when the date index has none for this content (an older version restored).
  async writePulled(rel, encBuf, meta, srcPath = rel, opts = {}) {
    const remoteEnc = isEncrypted(encBuf);
    if (!remoteEnc && SPECIAL.has(srcPath)) throw new Error('internal file arrived unencrypted: ignored');
    let plain = encBuf;
    let parsed = null;
    let pk = null; // the key that opened it
    if (remoteEnc) {
      try {
        parsed = parseEncrypted(encBuf);
        pk = this.keyForParsed(parsed);
        plain = pk ? await decryptParsed(pk, parsed) : null;
      } catch (_) {
        plain = null;
      }
      if (plain !== null && parsed.v === 2 && !(await pathTagOk(pk, srcPath, parsed, plain))) {
        throw new Error('integrity check failed: the file belongs to another path');
      }
    }
    const keep = this.settings.keepTimes !== false;
    const priv = !SPECIAL.has(rel) && (this.isPrivate(rel) || isPrivateParsed(parsed));
    if (priv && !(this.privateOpen && this.pkeys)) {
      // private folders closed: the note is kept encrypted, as it comes (only the password opens it)
      if (!remoteEnc) throw new Error('private note arrived unencrypted: ignored');
      const enc0 = ghPad(encBuf);
      const l0 = await gitBlobSha(enc0);
      const m0 = idxMatch(meta, l0) ? meta.m : opts.mtime > 0 ? opts.mtime : undefined;
      await this.fsx.write(rel, enc0, keep ? m0 : undefined, keep && meta && meta.c > 0 ? meta.c : undefined);
      // the local copy is always the version the note has here: restoring it never brings back an older one
      await this.backupWrite(rel, enc0, l0);
      return l0;
    }
    const encKey = priv ? this.pkeys : this.keys; // the key of this path on GitHub
    // Decrypted only with the vault open: what arrives while locking (the sync after encrypting) is
    // written encrypted, private notes too.
    const wantPlain = !SPECIAL.has(rel) && (this.status === 'unlocked' || (!priv && this.isEncryptExcluded(rel)));
    let out;
    let l;
    if (plain === null) {
      if (wantPlain) throw new Error('encrypted with another key');
      out = encBuf;
      l = await gitBlobSha(encBuf);
    } else {
      const fixed = await this.unwrapInjected(plain, pk);
      const canon = remoteEnc ? await encryptBytes(encKey, rel, plain) : null;
      if (wantPlain) out = fixed;
      else out = fixed === plain && canon ? canon : await encryptBytes(encKey, rel, fixed);
      l = await gitBlobSha(remoteEnc ? ghPad(canon) : plain);
    }
    // real date stored in GitHub (only if it belongs to this same content)
    const m = keep && idxMatch(meta, l) ? meta.m : keep && opts.mtime > 0 ? opts.mtime : undefined;
    const c = keep && meta && meta.c > 0 ? meta.c : undefined;
    await this.fsx.write(rel, out, m, c);
    if (plain !== null && !wantPlain) await this.backupWrite(rel, out); // checked above: it decrypted
    return l;
  }

  // ------------------------------------------------- damaged encrypted notes
  // Is this file a damaged encrypted note (its encrypted text was changed, so it cannot be decrypted)?
  // Returns the reason, or null. Without the right key in memory only the format can be checked.
  async damageOf(rel, buf) {
    if (!buf || buf.length < 20) return null;
    let b = buf;
    if (!isEncrypted(b)) {
      if (b[0] !== 37 && b[0] !== 45) return null; // neither '%' (the mark) nor '-' (properties on top)
      if (!markNear(b)) return null; // most notes stop here, without decoding any text
      const inner = extractInjected(b);
      if (!inner) {
        return cipherStartIn(fromUtf8(b.subarray(0, Math.min(b.length, 70000)))) >= 0
          ? 'characters were typed into its encrypted text'
          : null;
      }
      b = inner;
    }
    if (!strictCipherBody(b)) return 'characters are missing from (or were added to) its encrypted text';
    let parsed;
    try { parsed = parseEncrypted(b); } catch (_) { return 'its encrypted text is too short'; }
    const k = this.keyForParsed(parsed);
    if (!k) return null; // another key, or a private note with the private folders closed
    try { await decryptParsed(k, parsed); } catch (_) { return 'its encrypted text was changed (authentication failed)'; }
    return null;
  }

  // Is this copy from GitHub a good one for this path? It must decrypt with this vault's key and belong
  // to this path; an unencrypted copy is only accepted where GitHub keeps this path unencrypted.
  async goodCopy(rel, blob) {
    if (!isEncrypted(blob)) return false;
    if (!strictCipherBody(blob)) return false;
    let parsed;
    try { parsed = parseEncrypted(blob); } catch (_) { return false; }
    const k = this.keyForParsed(parsed);
    if (!k) {
      // private note with the private folders closed: only its format can be checked here (opening them
      // checks the rest, and restores it again if needed)
      return parsed.v === 2 && !this.pkeys && keyIdOf(parsed) === this.privateId();
    }
    let plain;
    try { plain = await decryptParsed(k, parsed); } catch (_) { return false; }
    if (parsed.v === 2 && !(await pathTagOk(k, rel, parsed, plain))) return false;
    return !(await this.damageOf(rel, plain)); // not an encrypted copy of an already damaged note
  }

  // Brings back the most recent good copy of a file from GitHub: the current one or, if that one is
  // damaged too, an older one from the repository's history (the last 30 versions of the file). It gets
  // the real modification date of that version (date index), or the date of its commit.
  // Returns { from } or null if there is no good copy.
  async restoreFromGitHub(rel) {
    const g = this.settings.github;
    const R = this.repoPath();
    const branch = (g.branch || 'main').trim();
    let localSha = null;
    try { localSha = await gitBlobSha(ghPad(await this.fsx.read(rel))); } catch (_) { /* missing */ }
    const name = await this.remoteName(rel);
    const contentAt = async (p, ref) => {
      const r = await this.gh('GET', `${R}/contents/${p.split('/').map(encodeURIComponent).join('/')}?ref=${encodeURIComponent(ref)}`);
      if (r.status === 404) return null;
      if (r.status < 200 || r.status >= 300) throw new Error(`GitHub ${r.status}: ${(r.json && r.json.message) || 'error'}`);
      return r.json && !Array.isArray(r.json) && r.json.sha ? r.json : null;
    };
    const refs = [];
    const h = await this.gh('GET', `${R}/commits?path=${encodeURIComponent(name)}&sha=${encodeURIComponent(branch)}&per_page=30`);
    if (h.status >= 200 && h.status < 300 && Array.isArray(h.json)) {
      for (const c of h.json) {
        const d = c && c.commit && c.commit.committer && c.commit.committer.date;
        if (c && c.sha) refs.push({ ref: c.sha, date: (d && Date.parse(d)) || 0 });
      }
    } else if (h.status !== 404) {
      throw new Error(`GitHub ${h.status}: ${(h.json && h.json.message) || 'error'}`);
    }
    if (!refs.length) refs.push({ ref: branch, date: 0 });
    const seen = new Set();
    for (let i = 0; i < refs.length; i++) {
      const { ref, date } = refs[i];
      const j = await contentAt(name, ref);
      if (!j && i === 0) return null; // deleted on GitHub (on another device): it is not brought back
      if (!j || seen.has(j.sha)) continue;
      seen.add(j.sha);
      if (j.sha === localSha) continue; // the same damaged copy
      const blob = j.encoding === 'base64' && j.content ? fromB64(j.content) : await this.downloadBlob(R, j.sha);
      if (!(await this.goodCopy(rel, blob))) continue;
      let meta = null; // the real dates of that version, in the file list of the same commit
      try {
        const mj = await contentAt(MANIFEST_FILE, ref);
        if (mj) {
          const mb = mj.encoding === 'base64' && mj.content ? fromB64(mj.content) : await this.downloadBlob(R, mj.sha);
          const e = (await readManifestPlain(await this.decryptRemoteInternal(MANIFEST_FILE, mb), (p) => this.remoteName(p))).files.get(name);
          if (e && e.m > 0 && e.h) meta = { m: e.m, h: e.h, c: e.c };
        }
      } catch (e) { this.log(`dates of the version of ${rel} not read: ${e.message}`); }
      await this.writePulled(rel, blob, meta, rel, { mtime: date });
      if (this.settings.shaCache) delete this.settings.shaCache[rel];
      return { from: i === 0 ? 'current version' : `version of ${date ? new Date(date).toLocaleString() : ref.slice(0, 7)}` };
    }
    return null;
  }

  // The copy of a file as it is stored on GitHub (encrypted and padded), or null (see readForSync).
  async ghBytes(rel, enc) {
    const d = await this.readForSync(rel, enc);
    return d ? ghPad(d) : d;
  }

  // Damaged encrypted notes: their last good copy is brought back from GitHub (they are never uploaded).
  // opts.inSync: called from inside a sync. opts.force: tried again even if it already failed.
  async restoreDamaged(list, opts = {}) {
    const ok = [];
    const bad = [];
    if (!list || !list.length) return { ok, bad };
    if (!this.damagedTried) this.damagedTried = new Map(); // path -> sha of the damaged copy already tried
    const todo = [];
    for (const rel of list) {
      let sha = '';
      try { sha = await gitBlobSha(await this.fsx.read(rel)); } catch (_) { continue; }
      if (!opts.force && this.damagedTried.get(rel) === sha) { bad.push(rel); continue; } // already reported
      this.damagedTried.set(rel, sha);
      todo.push(rel);
    }
    if (!todo.length) return { ok, bad };
    this.log(`damaged encrypted note(s): ${todo.join(', ')}`);
    // 1) the local backup (no network, and it is the exact version that got damaged)
    const rest = [];
    let fromBackup = 0;
    for (const rel of todo) {
      let done = false;
      try { done = await this.restoreFromBackup(rel); } catch (e) { console.error('[Vault Lock] restore from the local backup', rel, e); }
      if (done) {
        ok.push(rel);
        fromBackup++;
        this.damagedTried.delete(rel);
        this.log(`restored from the local backup: ${rel}`);
      } else {
        rest.push(rel);
      }
    }
    // 2) GitHub: the current version or an older one from the history
    const none = [];
    const errs = [];
    const viaGitHub = this.canSync() && !!this.keys;
    if (rest.length && !viaGitHub) none.push(...rest);
    if (rest.length && viaGitHub) {
      const own = !opts.inSync;
      let locked = true;
      if (own) {
        for (let i = 0; this.syncing && i < 600; i++) await sleep(100);
        if (this.syncing) locked = false;
        else this.syncing = true;
      }
      if (!locked) {
        for (const rel of rest) this.damagedTried.delete(rel);
        new Notice('Vault Lock: a sync is running; the damaged notes will be restored at the next sync.', 10000);
        errs.push(...rest);
      } else {
        try {
          for (const rel of rest) {
            try {
              const r = await this.restoreFromGitHub(rel);
              if (r) {
                ok.push(rel);
                this.damagedTried.delete(rel);
                this.log(`restored from GitHub (${r.from}): ${rel}`);
              } else {
                none.push(rel);
              }
            } catch (e) {
              console.error('[Vault Lock] restore from GitHub', rel, e);
              this.damagedTried.delete(rel); // tried again at the next sync
              errs.push(rel);
            }
          }
        } finally {
          if (own) this.syncing = false;
        }
      }
    }
    if (ok.length) {
      const src = fromBackup === ok.length ? 'from the local backup' : fromBackup ? 'from the local backup and GitHub' : 'from GitHub';
      new Notice(
        `Vault Lock: ${ok.length} encrypted note(s) had been damaged (their encrypted text was changed) and were restored ` +
          `${src}: ${shortList(ok)}.`,
        15000
      );
    }
    if (none.length) {
      const where = viaGitHub ? 'in the local backup or on GitHub' : 'in the local backup (GitHub sync is off)';
      const tip = this.backupOn() ? '' : ' Turn on "Local backup of encrypted notes" in Settings → Vault Lock to have one next time.';
      this.log(`damaged, no good copy ${where}: ${none.join(', ')}`);
      new Notice(
        `Vault Lock: ${none.length} encrypted note(s) are damaged and there is no good copy ${where}: ${shortList(none)}. ` +
          `They were left as they are and are not uploaded.${tip}`,
        0
      );
    }
    if (errs.length && viaGitHub) {
      new Notice(`Vault Lock: ${errs.length} damaged note(s) could not be restored now (GitHub error). Trying again at the next sync.`, 12000);
    }
    return { ok, bad: bad.concat(none, errs) };
  }

  // ------------------------------------------------- local backup of encrypted notes
  // The latest encrypted copy of each note that is encrypted on this device, in the hidden folder
  // BACKUP_DIR, with the same key (private notes with the private key). It is never decrypted, synced
  // or shown by Obsidian, and a copy is rewritten only when its note changes.
  backupOn() {
    return this.settings.localBackup !== false;
  }

  backupPath(rel) {
    return BACKUP_DIR + '/' + rel;
  }

  // Id of the vault key, also with the vault locked (from the verifier).
  vaultKeyId() {
    if (this.keys) return this.keys.id;
    try { return keyIdOf(parseEncrypted(fromB64(this.settings.verifier))); } catch (_) { return null; }
  }

  // Keeps the encrypted copy of a note (only if it changed). sha: its git sha, when already known.
  async backupWrite(rel, enc, sha) {
    if (!this.backupOn()) return false;
    if (!this.settings.backupShas) this.settings.backupShas = {};
    if (sha && this.settings.backupShas[rel] === sha) return false; // unchanged (the usual case): nothing else to check
    if (SPECIAL.has(rel) || !this.shouldEncryptLocal(rel) || !isEncrypted(enc)) return false;
    try {
      const s = sha || (await gitBlobSha(enc));
      if (this.settings.backupShas[rel] === s) return false;
      if (!strictCipherBody(enc)) return false; // never a copy of a damaged text
      const st = await this.fsx.stat(rel);
      await this.fsx.write(this.backupPath(rel), enc, st ? Math.round(st.mtime) : undefined);
      this.settings.backupShas[rel] = s;
      this.backupDirty = true;
      return true;
    } catch (e) {
      console.error('[Vault Lock] local backup', rel, e);
      return false;
    }
  }

  // The same, synchronous (emergency encryption when Obsidian closes).
  backupWriteSync(rel, enc) {
    if (!this.backupOn() || SPECIAL.has(rel) || !this.fsx.isNode || !nodeCrypto || !this.shouldEncryptLocal(rel)) return;
    try {
      const s = nodeCrypto.createHash('sha1').update(`blob ${enc.length}\0`).update(enc).digest('hex');
      if (!this.settings.backupShas) this.settings.backupShas = {};
      if (this.settings.backupShas[rel] === s) return;
      let m;
      try { m = Math.round(fs.statSync(this.fsx.abs(rel)).mtimeMs); } catch (_) { m = undefined; }
      this.fsx.writeSync(this.backupPath(rel), enc, m);
      this.settings.backupShas[rel] = s;
    } catch (e) {
      console.error('[Vault Lock] local backup', rel, e);
    }
  }

  // 2.1.15: many changes in a row (a folder renamed or deleted) are saved once, 2 s after the first.
  saveSoon() {
    if (this.saveTimer) return;
    this.saveTimer = setTimeout(() => {
      this.saveTimer = null;
      this.saveSettings();
    }, 2000);
  }

  async saveBackupState() {
    if (!this.backupDirty) return;
    this.backupDirty = false;
    try { await this.saveSettings(); } catch (e) { this.log('local backup state not saved: ' + e.message); }
  }

  // Brings back the copy kept in the local backup, if it is good. Returns true if the note was restored.
  async restoreFromBackup(rel) {
    if (SPECIAL.has(rel)) return false;
    const bp = this.backupPath(rel);
    let buf;
    try {
      if (!(await this.fsx.exists(bp))) return false;
      buf = await this.fsx.read(bp);
    } catch (_) {
      return false;
    }
    if (!isEncrypted(buf) || !strictCipherBody(buf)) return false;
    let parsed;
    try { parsed = parseEncrypted(buf); } catch (_) { return false; }
    const k = this.keyForParsed(parsed);
    let out = buf;
    if (k) {
      let plain;
      try { plain = await decryptParsed(k, parsed); } catch (_) { return false; }
      if (await this.damageOf(rel, plain)) return false;
      const priv = this.isPrivate(rel);
      // decrypted only with the vault open (and the private folders open, for a private note)
      const wantPlain = this.status === 'unlocked' ? !(priv && !this.privateOpen) : !priv && this.isEncryptExcluded(rel);
      const ek = this.keyFor(rel);
      if (wantPlain) out = plain;
      else if (ek) out = await encryptBytes(ek, rel, plain); // also re-keyed for this path (the note was moved)
    } else {
      // without its key (private folders closed): only this vault's copies are put back, as they are
      const id = keyIdOf(parsed);
      if (id !== this.privateId() && id !== this.vaultKeyId()) return false;
    }
    const st = await this.fsx.stat(bp);
    await this.fsx.write(rel, out, this.settings.keepTimes !== false && st ? Math.round(st.mtime) : undefined);
    if (this.settings.shaCache) delete this.settings.shaCache[rel];
    return true;
  }

  // Deletes the copy of a note (and the backup folders left empty: their names would stay visible).
  async removeBackup(rel) {
    if (this.settings.backupShas) delete this.settings.backupShas[rel];
    this.backupDirty = true;
    const bp = this.backupPath(rel);
    try { await this.fsx.remove(bp); } catch (_) { return; }
    await this.pruneBackupDirs(bp);
  }

  // 2.1.2: removes the folders (and their parent folders) that the given removed files left empty, the
  // deepest first. Never the config folder, .git, the trash or the backups, and never a folder with
  // anything inside (checked on disk).
  async pruneEmptyDirs(paths) {
    if (!this.fsx || typeof this.fsx.rmdirIfEmpty !== 'function') return 0;
    const skip = new Set([...this.skipTop(), TRASH_DIR].map((x) => x.toLowerCase()));
    const dirs = new Set();
    for (const p of paths || []) {
      const segs = String(p).split('/');
      if (segs.length < 2 || skip.has(segs[0].toLowerCase())) continue;
      for (let i = segs.length - 1; i >= 1; i--) dirs.add(segs.slice(0, i).join('/'));
    }
    const list = [...dirs].sort((a, b) => b.split('/').length - a.split('/').length);
    let n = 0;
    for (const d of list) {
      if (await this.fsx.rmdirIfEmpty(d)) n++;
    }
    return n;
  }

  // Command "Remove empty folders": the folders with no file inside (only empty folders, or nothing),
  // shown first. For the ones left behind by syncs of versions before 2.1.2.
  cleanEmptyFolders() {
    const root = this.app.vault.getRoot();
    const skip = new Set([...this.skipTop(), TRASH_DIR].map((x) => x.toLowerCase()));
    const isFolder = (f) => f && Array.isArray(f.children);
    const memo = new Map();
    const empty = (f) => {
      if (memo.has(f)) return memo.get(f);
      const v = f.children.every((c) => isFolder(c) && empty(c));
      memo.set(f, v);
      return v;
    };
    const all = [];
    const top = [];
    const walk = (f, inEmpty) => {
      for (const c of f.children || []) {
        if (!isFolder(c)) continue;
        if (f === root && skip.has(String(c.name).toLowerCase())) continue;
        const e = inEmpty || empty(c);
        if (e) {
          all.push(c.path);
          if (!inEmpty) top.push(c.path);
        }
        walk(c, e);
      }
    };
    walk(root, false);
    if (!top.length) {
      new Notice('Vault Lock: there are no empty folders.');
      return;
    }
    const shown = top.slice(0, 25).join('\n') + (top.length > 25 ? `\n… and ${top.length - 25} more` : '');
    const modal = new ConfirmModal(
      this.app,
      `Remove ${top.length} empty folder(s)?`,
      'They have no notes or files inside (only empty folders, if any):\n\n' + shown,
      async () => {
        const list = all.slice().sort((a, b) => b.split('/').length - a.split('/').length);
        let n = 0;
        for (const d of list) {
          try { if (await this.fsx.rmdirIfEmpty(d)) n++; } catch (_) { /* ignore */ }
        }
        new Notice(`Vault Lock: ${n} empty folder(s) removed.`);
      },
      'Remove',
      'Cancel'
    );
    const open = modal.onOpen.bind(modal);
    modal.onOpen = () => { open(); modal.contentEl.querySelectorAll('p').forEach((el) => { el.style.whiteSpace = 'pre-wrap'; }); };
    modal.open();
  }

  async pruneBackupDirs(bp) {
    if (typeof this.fsx.rmdirIfEmpty !== 'function') return;
    let d = bp.slice(0, bp.lastIndexOf('/'));
    while (d.startsWith(BACKUP_DIR + '/')) {
      if (!(await this.fsx.rmdirIfEmpty(d))) break;
      d = d.slice(0, d.lastIndexOf('/'));
    }
  }

  // A note (or folder) renamed or moved: its copy goes with it.
  // 2.1.13: one rename after another. Renaming a folder arrives as one change for the folder and one for each
  // note in it: at the same time, two of them moved the same copy and its record was lost.
  moveBackups(oldPath, newPath) {
    const run = (this.moveRun || Promise.resolve()).catch(() => {}).then(() => this.moveBackupsNow(oldPath, newPath));
    this.moveRun = run;
    return run;
  }

  async moveBackupsNow(oldPath, newPath) {
    const map = this.settings.backupShas;
    if (!map || !oldPath || !newPath || oldPath === newPath) return 0;
    const moves = [];
    for (const k of Object.keys(map)) {
      if (k === oldPath) moves.push([k, newPath]);
      else if (k.startsWith(oldPath + '/')) moves.push([k, newPath + k.slice(oldPath.length)]);
    }
    for (const [a, b] of moves) {
      try {
        if (await this.fsx.exists(this.backupPath(a))) {
          await this.fsx.rename(this.backupPath(a), this.backupPath(b));
          await this.pruneBackupDirs(this.backupPath(a));
        }
        if (!(a in map)) continue; // deleted meanwhile
        map[b] = map[a]; // encrypted for the old path: rewritten the next time the note is encrypted
        delete map[a];
      } catch (e) {
        console.error('[Vault Lock] local backup (move)', a, e);
      }
    }
    if (moves.length) this.saveSoon();
    return moves.length;
  }

  // A note (or folder) deleted: its copy is deleted too.
  async onVaultDelete(f) {
    const p = f && f.path;
    const map = this.settings.backupShas;
    if (!p || !map) return 0;
    let n = 0;
    for (const k of Object.keys(map)) {
      if ((k === p || k.startsWith(p + '/')) && !(await this.fsx.exists(k))) {
        await this.removeBackup(k);
        n++;
      }
    }
    if (n) this.saveSoon();
    return n;
  }

  // Copies of notes that no longer exist, or are no longer encrypted on this device.
  async pruneBackups(files) {
    const map = this.settings.backupShas;
    if (!map) return;
    const have = new Set(files);
    for (const rel of Object.keys(map)) {
      if (!this.backupOn() || !have.has(rel) || !this.shouldEncryptLocal(rel)) await this.removeBackup(rel);
    }
  }

  async clearBackups() {
    this.settings.backupShas = {};
    this.backupDirty = true;
    try { await this.fsx.removeDir(BACKUP_DIR); } catch (e) { console.error('[Vault Lock] local backup (delete)', e); }
  }

  // After unlocking or opening the private folders: restored without holding up the vault. Locking and
  // closing the private folders wait for it.
  restoreInBackground(list, opts = {}) {
    if (!list || !list.length) return Promise.resolve(null);
    const p = this.restoreDamaged(list, opts)
      .then(async (r) => {
        if (r.ok.length) await this.refreshOpenViews();
        return r;
      })
      .catch((e) => {
        console.error('[Vault Lock] restore damaged notes', e);
        return null;
      });
    this.restoring = p;
    p.then(() => { if (this.restoring === p) this.restoring = null; });
    return p;
  }

  // Command and button on the locked card: restores this note from GitHub if it is damaged.
  async restoreNote(rel) {
    if (!rel) return new Notice('Vault Lock: open the damaged note first.');
    if (this.status !== 'unlocked' || !this.keys) return new Notice('Vault Lock: unlock the vault first.');
    if (this.isPrivate(rel) && !this.privateOpen) {
      this.askOpenPrivate(`"${rel}" is in a private folder. Open the private folders: if the note is damaged, it is restored from GitHub then.`);
      return null;
    }
    let buf;
    try { buf = await this.fsx.read(rel); } catch (e) { return new Notice('Vault Lock: ' + e.message); }
    const why = await this.damageOf(rel, buf);
    if (!why) {
      return new Notice(
        isEncrypted(buf) && !this.keyForParsed(parseEncrypted(buf))
          ? 'Vault Lock: this note is not damaged, but it is encrypted with another password (changed on another device?). Lock and use "Reconnect to GitHub".'
          : 'Vault Lock: this note is not damaged.',
        10000
      );
    }
    const r = await this.restoreInBackground([rel], { force: true });
    return r;
  }

  noteLockState(rel) {
    if (this.status !== 'unlocked') return 'locked';
    if (rel && this.isPrivate(rel) && !this.privateOpen) return 'private';
    return 'unreadable';
  }

  // The card shown instead of the encrypted text (editor and reading view).
  lockedCard(rel) {
    const box = document.createElement('div');
    box.className = 'vault-lock-card';
    box.setAttribute('contenteditable', 'false');
    const add = (tag, cls, text) => {
      const e = document.createElement(tag);
      e.className = cls;
      if (text) e.textContent = text;
      box.appendChild(e);
      return e;
    };
    const st = this.noteLockState(rel);
    add('div', 'vault-lock-card-title', '🔒 Encrypted note');
    add('p', 'vault-lock-card-text', {
      locked: 'The vault is locked.',
      private: 'This note is in a private folder, which is closed on this device. Open the private folders to read and edit it.',
      unreadable:
        'This note could not be decrypted on this device: its encrypted text was changed (damaged), or it was encrypted with ' +
        'another password. It cannot be edited here, so it is not damaged any further.',
    }[st]);
    const row = add('div', 'vault-lock-card-buttons', '');
    const btn = (label, fn) => {
      const b = document.createElement('button');
      b.className = 'mod-cta';
      b.textContent = label;
      b.addEventListener('click', (ev) => {
        ev.preventDefault();
        ev.stopPropagation();
        fn();
      });
      row.appendChild(b);
    };
    if (st === 'private') btn('Open the private folders', () => this.askOpenPrivate());
    if (st === 'unreadable') btn('Restore a good copy', () => this.restoreNote(rel));
    return box;
  }

  // Reading view: an encrypted note shows the card instead of its encrypted text.
  lockedPreview(el, ctx) {
    let info = null;
    try { info = ctx && typeof ctx.getSectionInfo === 'function' ? ctx.getSectionInfo(el) : null; } catch (_) { info = null; }
    if (!info || typeof info.text !== 'string') return;
    const t = info.text;
    const c0 = t.charCodeAt(0);
    if (c0 !== 37 && c0 !== 45) return; // '%' or '-'
    const start = cipherStartIn(t);
    if (start < 0) return;
    let line = 0;
    for (let i = t.indexOf('\n'); i >= 0 && i < start; i = t.indexOf('\n', i + 1)) line++;
    if (info.lineEnd < line) return; // the properties above it
    while (el.firstChild) el.removeChild(el.firstChild);
    if (info.lineStart <= line) el.appendChild(this.lockedCard(ctx.sourcePath));
  }

  noteEditBlocked() {
    const now = Date.now();
    if (this._editWarn && now - this._editWarn < 5000) return;
    this._editWarn = now;
    setTimeout(() => new Notice('Vault Lock: this note is encrypted and cannot be edited here: changing its encrypted text would destroy it.', 6000), 0);
  }

  async localPlain(rel) {
    const b = await this.fsx.read(rel);
    return isEncrypted(b) ? this.decryptAny(b) : b;
  }

  // ------------------------------------------------------------ GitHub repository (2.0 format)
  repoIdent(o) {
    const r = o || this.settings.github;
    return `${(r.owner || '').trim()}/${(r.repo || '').trim()}@${(r.branch || 'main').trim()}`.toLowerCase();
  }

  // The name a path has on GitHub (computed once per key).
  async remoteName(rel) {
    const k = this.keys;
    if (!this._names || this._namesKey !== k.id) {
      this._names = new Map();
      this._namesKey = k.id;
    }
    let n = this._names.get(rel);
    if (!n) {
      n = await remoteNameOf(k, rel);
      this._names.set(rel, n);
    }
    return n;
  }

  // Forgets what was synced (history, version of the repository): the next sync is like the first one,
  // deleting nothing on either side. The first-level folders already synced are not taken for new ones.
  forgetSyncState() {
    const g = this.settings.github;
    const roots = VaultLockPlugin.rootsOf(Object.keys(g.syncedShas || {}));
    g.allowedNew = [...new Map([...(g.allowedNew || []), ...roots].map((x) => [x.toLowerCase(), x])).values()];
    g.syncedShas = {};
    g.lastCommit = null;
    g.repoId = null;
    g.repoSeq = 0;
    g.manifestSha = null;
    if (this.settings.settingsSync) this.settings.settingsSync.seq = 0; // the settings copy's version belongs to the repository too
  }

  // 2.1.1: the repository's files without listing the whole tree at once (GitHub answered "500" when the
  // settings folder held thousands of files): the top folder, then f/ on its own. settings/ is skipped (it has
  // a file list of its own); with opts.settingsIndex, only its index is looked up. Other folders (not made by
  // Vault Lock) are listed whole, so they are still reported. Same shape as a recursive listing.
  async listVaultTree(R, treeSha, opts = {}) {
    const out = [];
    // 2.1.4: what settings/ takes on GitHub, from the listing already made to find its index (no extra request)
    const settings = { bytes: 0, files: 0 };
    const root = await this.ghOk('GET', `${R}/git/trees/${treeSha}`);
    if (root.truncated) throw new Error('The repository tree is too large to list.');
    for (const t of root.tree || []) {
      if (t.type !== 'tree') { out.push(t); continue; }
      if (t.path === SETTINGS_DIR) {
        if (!opts.settingsIndex) continue;
        const sub = await this.ghOk('GET', `${R}/git/trees/${t.sha}`);
        for (const x of sub.tree || []) {
          if (x.type !== 'blob') continue;
          settings.bytes += Number(x.size) || 0;
          if (SETTINGS_NAME_RE.test(SETTINGS_DIR + '/' + x.path)) settings.files++;
        }
        const ix = (sub.tree || []).find((x) => x.type === 'blob' && SETTINGS_DIR + '/' + x.path === SETTINGS_INDEX);
        if (ix) out.push({ ...ix, path: SETTINGS_INDEX });
        continue;
      }
      out.push(t);
      const rec = t.path === BLOB_DIR ? '' : '?recursive=1';
      const sub = await this.ghOk('GET', `${R}/git/trees/${t.sha}${rec}`);
      if (sub.truncated) throw new Error('The repository tree is too large to list.');
      for (const x of sub.tree || []) out.push({ ...x, path: t.path + '/' + x.path });
    }
    return { tree: out, truncated: false, settings };
  }

  // Reads the repository: branch, tree and file list. opts.keys: the key of the file list (default: the
  // vault key); null = do not decrypt it yet (clone: the key is derived from the list itself).
  // opts.noCreate: do not initialize an empty repository. A repository that is not empty and has no file
  // list (1.x format, or not made by Vault Lock) throws an error with .notV3.
  async readRemote(R, branch, opts = {}) {
    const headSha = opts.noCreate ? await this.getHead(R, branch) : await this.ensureBranch(R, branch);
    const st = {
      headSha, baseTree: null, hasInit: false, tree: new Map(), other: [], manifestSha: null, manifestBlob: null,
      manifest: null, remote: new Map(), idx: new Map(), rcfg: null, names: new Map(), ignored: [], tamper: [],
      settingsIndexSha: null,
      // 2.1.4: sizes on GitHub, as the listing gives them (Storage usage)
      sizes: new Map(), ownBytes: 0, otherBytes: 0, settingsSize: { bytes: 0, files: 0 },
    };
    if (!headSha) return st;
    const commit = await this.ghOk('GET', `${R}/git/commits/${headSha}`);
    st.baseTree = commit.tree.sha;
    st.headDate = Date.parse((commit.committer && commit.committer.date) || (commit.author && commit.author.date) || '') || 0; // 2.1.7
    const treeRes = await this.listVaultTree(R, st.baseTree, { settingsIndex: true });
    if (treeRes.settings) st.settingsSize = treeRes.settings;
    for (const t of treeRes.tree || []) {
      if (t.type !== 'blob') continue;
      const size = Number(t.size) || 0;
      if (t.path === INIT_FILE) { st.hasInit = true; st.ownBytes += size; }
      else if (t.path === MANIFEST_FILE) { st.manifestSha = t.sha; st.ownBytes += size; }
      else if (NAME_RE.test(t.path)) { st.tree.set(t.path, t.sha); st.sizes.set(t.path, size); }
      // the copy of Obsidian's settings (2.1) has a file list of its own: the sync leaves it as it is
      else if (t.path === SETTINGS_INDEX) st.settingsIndexSha = t.sha;
      else if (SETTINGS_NAME_RE.test(t.path)) continue;
      else { st.other.push(t.path); st.otherBytes += size; }
    }
    if (!st.manifestSha) {
      if (st.tree.size || st.other.length) {
        const e = new Error('not a Vault Lock 2.0 repository');
        e.notV3 = true;
        e.legacy = st.other.some((p) => p === IDX_FILE || p === REPO_FILE || p === CFG_FILE);
        throw e;
      }
      return st; // empty (or only the initialization file)
    }
    st.manifestBlob = await this.downloadBlob(R, st.manifestSha);
    if (opts.keys === null) return st;
    return this.openManifest(st, opts.keys || this.keys);
  }

  // Decrypts and checks the file list. Every entry must be named after its path (the HMAC), and GitHub must
  // hold exactly the copy the list pins: anything else goes to st.tamper and is never applied (the files
  // are always downloaded by the sha the list gives).
  async openManifest(st, keys) {
    let parsed;
    try { parsed = parseEncrypted(st.manifestBlob); } catch (_) { throw securityError('the file list on GitHub is damaged'); }
    if (keyIdOf(parsed) !== keys.id) {
      // made with this key and only its header changed: altered on GitHub
      let altered = false;
      try { await decryptParsed(keys, { ...parsed, hdr: keys.hdr }); altered = true; } catch (_) { /* another key */ }
      if (altered) throw securityError('the file list on GitHub was modified (its header was changed)');
      const e = new Error(
        'The GitHub copy is encrypted with a different key (a new password was created on this device, or the password was changed on another one). ' +
          'Nothing was synced. Lock and click "Reconnect to GitHub" with your password. If nobody changed the password, someone may have replaced the content of your repository: review its history on GitHub.'
      );
      e.otherKey = true;
      throw e;
    }
    const nameOf = keys === this.keys ? (p) => this.remoteName(p) : (p) => remoteNameOf(keys, p);
    let m;
    try {
      const plain = await decryptParsed(keys, parsed);
      if (!(await pathTagOk(keys, MANIFEST_FILE, parsed, plain))) throw new Error('path');
      m = await readManifestPlain(plain, nameOf); // 2.1.5: format 3 or 4 (compressed)
    } catch (e) {
      if (e && e.cannotInflate) throw e;
      throw securityError('the file list on GitHub did not pass the security check (it was modified)');
    }
    // case-insensitive file systems (Windows, macOS): two names that differ only in capitals would overwrite each other
    const ci = this.fsx && this.fsx.isNode && typeof process !== 'undefined' && (process.platform === 'win32' || process.platform === 'darwin');
    const folded = new Set();
    for (const [n, e] of m.files) {
      if ((await nameOf(e.p)) !== n) throw securityError('the file list on GitHub is inconsistent');
      st.names.set(e.p, n);
      if (!this.safeRemotePath(e.p) || (ci && folded.has(e.p.toLowerCase()))) {
        st.ignored.push(e.p);
        continue;
      }
      if (ci) folded.add(e.p.toLowerCase());
      st.remote.set(e.p, e.s);
      if (e.m > 0 && e.h) st.idx.set(e.p, { m: e.m, h: e.h, c: e.c });
      const t = st.tree.get(n);
      if (t !== e.s) st.tamper.push({ path: e.p, name: n, sha: e.s, why: t ? 'replaced on GitHub' : 'missing on GitHub' });
    }
    for (const n of st.tree.keys()) if (!m.files.has(n)) st.tamper.push({ name: n, why: 'added on GitHub' });
    for (const p of st.other) st.tamper.push({ name: p, why: 'added on GitHub' });
    st.manifest = m;
    st.rcfg = VaultLockPlugin.cfgOfManifest(m.cfg);
    return st;
  }

  // The repository settings kept in the file list.
  static cfgOfManifest(c) {
    if (!c || typeof c !== 'object' || typeof c.t !== 'number') return null;
    return {
      t: c.t,
      privateFolders: Array.isArray(c.privateFolders) ? c.privateFolders.filter((x) => typeof x === 'string') : [],
      devices: VaultLockPlugin.cleanDevices(c.devices),
    };
  }

  cfgForManifest() {
    const g = this.settings.github;
    return { t: g.cfgT || Date.now(), privateFolders: g.privateFolders || [], devices: g.devices || {} };
  }

  async manifestEntry(R, enc) {
    if (enc.length > INLINE_MAX) {
      const b = await this.ghOk('POST', `${R}/git/blobs`, { content: toB64(enc), encoding: 'base64' });
      return { path: MANIFEST_FILE, mode: '100644', type: 'blob', sha: b.sha };
    }
    return { path: MANIFEST_FILE, mode: '100644', type: 'blob', content: fromUtf8(enc) };
  }

  commitMessage() {
    return (this.settings.github.commitMessage || 'Encrypted backup {{date}}').replace(/\{\{(date|fecha)\}\}/g, new Date().toLocaleString());
  }

  // A repository that is not in the 2.0 format: what to do.
  formatError(e, clone = false) {
    const g = this.settings.github;
    const name = `${(g.owner || '').trim()}/${(g.repo || '').trim()}`;
    const x = new Error(
      e.legacy
        ? `${name} uses the format of Vault Lock 1.x, which shows the names of your files and folders on GitHub. Vault Lock 2.0 does not sync with it. ` +
            (clone
              ? 'On the device that has your vault, move it to a new repository first (Settings → Vault Lock → Sync with GitHub), then download that one here.'
              : 'Create a new private repository (empty, without README), give your token access to it (keep its access to this one), type its name in ' +
                  'Settings → Vault Lock → Sync with GitHub → Repository and sync: everything is copied there with the names hidden, also what is not on ' +
                  `this device. Then delete ${name} on GitHub.`)
        : `${name} is not empty and was not created by Vault Lock 2.0. Use an empty private repository (created without README).`
    );
    x.notV3 = true;
    return x;
  }

  // If the repository no longer exists (e.g. it was deleted from another device): sync is turned off
  // here and the history is forgotten, so it stops trying and nothing is deleted when another is set up.
  async readRemoteOrGone(R, branch, opts) {
    try {
      return await this.readRemote(R, branch, opts);
    } catch (e) {
      if (e.repoGone) await this.onRepoGone(e.message);
      if (e.notV3) throw this.formatError(e);
      throw e;
    }
  }

  // The sync history is kept: if the repository comes back (for example, the token is given access again)
  // nothing has to be compared again, and another repository is recognized as such (repoIdent, repoId).
  async onRepoGone(msg) {
    const g = this.settings.github;
    g.enabled = false;
    await this.saveSettings();
    new Notice('Vault Lock: ' + msg, 0); // stays until you close it
    this.refreshSettingTab();
  }

  // Settings of a 1.x repository (read when moving it).
  async loadRepoConfig(R, sha) {
    if (!sha) return null;
    let j = null;
    try {
      j = JSON.parse(fromUtf8(await this.decryptRemoteInternal(REPO_FILE, await this.downloadBlob(R, sha))));
    } catch (e) {
      this.log('settings of the previous repository not read: ' + e.message);
      return null;
    }
    if (!j || typeof j.t !== 'number') return null;
    return {
      t: j.t,
      privateFolders: Array.isArray(j.privateFolders) ? j.privateFolders : [],
      devices: VaultLockPlugin.cleanDevices(j.devices),
    };
  }

  // Adopts the repository settings (the private folders). Returns { priv: they changed }.
  adoptRepoConfig(rc) {
    const g = this.settings.github;
    const before = (g.privateFolders || []).slice().sort().join('\n');
    g.privateFolders = rc.privateFolders || [];
    g.cfgT = rc.t;
    return { priv: before !== g.privateFolders.slice().sort().join('\n') };
  }

  // Date index of a 1.x repository: { path: [modification, start of the sha, creation] } (read when moving).
  async loadMtimeIndex(R, sha) {
    const idx = new Map();
    if (!sha || !this.keys) return idx;
    try {
      const j = JSON.parse(fromUtf8(await this.decryptRemoteInternal(IDX_FILE, await this.downloadBlob(R, sha))));
      for (const [p, v] of Object.entries((j && j.f) || {})) {
        if (Array.isArray(v) && typeof v[0] === 'number' && v[0] > 0 && typeof v[1] === 'string' && v[1]) {
          idx.set(p, { m: v[0], h: v[1], c: typeof v[2] === 'number' && v[2] > 0 ? v[2] : 0 });
        }
      }
    } catch (e) {
      this.log('dates of the previous repository not read: ' + e.message);
    }
    return idx;
  }

  // Can a file of a 1.x repository be copied as it is? It must be a Vault Lock encrypted file; made with
  // this vault's key, it must also authenticate and belong to its path. Other keys (and private notes with
  // the private folders closed) are copied as they are.
  async legacyProblem(p, blob) {
    if (!isEncrypted(blob)) return 'not encrypted';
    let parsed;
    try { parsed = parseEncrypted(blob); } catch (_) { return 'damaged'; }
    const k = this.keyForParsed(parsed);
    if (!k) return null;
    let plain;
    try { plain = await decryptParsed(k, parsed); } catch (_) { return 'modified or damaged (authentication failed)'; }
    if (!(await pathTagOk(k, p, parsed, plain))) return 'belongs to another file';
    return null;
  }

  // 2.0: moves the vault from a 1.x repository (names visible on GitHub) to the new, empty repository, in
  // the 2.0 format. Every file is copied as it was (already encrypted), also the ones that are not on this
  // device; those that are exactly the version this device last synced are taken from here, not downloaded.
  async copyFromLegacy(src, R, branch, st, say) {
    const g = this.settings.github;
    const name = `${src.owner}/${src.repo}`;
    const SR = `/repos/${encodeURIComponent(src.owner)}/${encodeURIComponent(src.repo)}`;
    say(`Reading ${name}…`);
    let head = null;
    try { head = await this.getHead(SR, src.branch || 'main'); } catch (e) { this.log(`${name} not read: ${e.message}`); }
    if (!head) {
      throw new Error(
        `To move your vault to ${g.owner}/${g.repo}, Vault Lock has to read the previous repository, ${name}, and the token cannot read it (or it is empty). ` +
          'On GitHub → Settings → Developer settings → Fine-grained tokens, edit the token so it has access to both repositories, and sync again. ' +
          `If everything you need is on this device, click "Restart sync" instead: only what is here is uploaded, and what is only in ${name} is not copied.`
      );
    }
    const commit = await this.ghOk('GET', `${SR}/git/commits/${head}`);
    const tr = await this.ghOk('GET', `${SR}/git/trees/${commit.tree.sha}?recursive=1`);
    if (tr.truncated) throw new Error(`${name} is too large to list.`);
    let idxSha = null;
    let cfgSha = null;
    const old = new Map();
    for (const t of tr.tree || []) {
      if (t.type !== 'blob') continue;
      if (t.path === IDX_FILE) idxSha = t.sha;
      else if (t.path === REPO_FILE) cfgSha = t.sha;
      else if (t.path === MANIFEST_FILE) throw new Error(`${name} is already in the 2.0 format.`);
      else if (t.path !== INIT_FILE && t.path !== OLD_TFA_FILE) old.set(t.path, t.sha);
    }
    const oldIdx = await this.loadMtimeIndex(SR, idxSha);
    const rcfg = await this.loadRepoConfig(SR, cfgSha);
    const base = g.syncedShas || {};
    const copied = new Map(); // path -> encrypted copy, as it goes to the new repository
    const skipped = [];
    let fromHere = 0;
    let n = 0;
    await runPool([...old], 4, async ([p, sha]) => {
      n++;
      if (n % 25 === 0 || n === old.size) say(`Copying from ${name}… ${n}/${old.size}`, n, old.size);
      let data = null;
      const b = base[p];
      if (b && b.r === sha && b.l === sha) {
        // the version this device last synced, unchanged here: taken from this device
        try {
          const loc = await this.readForSync(p, true);
          if (loc && (await gitBlobSha(loc)) === sha) { data = loc; fromHere++; }
        } catch (_) { data = null; } // damaged or unreadable here: downloaded instead
      }
      if (!data) {
        try {
          const blob = await this.downloadBlob(SR, sha);
          const why = await this.legacyProblem(p, blob);
          if (why) { skipped.push(`${p} (${why})`); return; }
          data = blob;
        } catch (e) {
          skipped.push(`${p} (${e.message})`);
          return;
        }
      }
      copied.set(p, ghPad(data));
    });
    say(`Uploading to ${g.owner}/${g.repo}…`);
    const files = new Map();
    let cur = st.baseTree;
    let batch = [];
    let size = 0;
    const flush = async () => {
      if (!batch.length) return;
      const r = await this.ghOk('POST', `${R}/git/trees`, cur ? { base_tree: cur, tree: batch } : { tree: batch });
      cur = r.sha;
      batch = [];
      size = 0;
    };
    let up = 0;
    for (const [p, data] of copied) {
      up++;
      if (up % 25 === 0 || up === copied.size) say(`Uploading to ${g.owner}/${g.repo}… ${up}/${copied.size}`, up, copied.size);
      const nm = await this.remoteName(p);
      const s = await gitBlobSha(data);
      if (data.length > INLINE_MAX) {
        const b = await this.ghOk('POST', `${R}/git/blobs`, { content: toB64(data), encoding: 'base64' });
        batch.push({ path: nm, mode: '100644', type: 'blob', sha: b.sha });
      } else {
        batch.push({ path: nm, mode: '100644', type: 'blob', content: fromUtf8(data) });
        size += data.length;
      }
      // real dates: only the ones that belonged to that same content
      const e = oldIdx.get(p);
      const dated = !!(e && old.get(p).startsWith(e.h));
      files.set(nm, { p, s, m: dated ? e.m : 0, h: dated ? s.slice(0, IDX_HLEN) : '', c: dated ? e.c : 0 });
      if (size >= BATCH_BYTES || batch.length >= BATCH_ENTRIES) await flush();
    }
    if (st.hasInit) batch.push({ path: INIT_FILE, mode: '100644', type: 'blob', sha: null });
    await flush();
    // GitHub must hold exactly what the file list will pin
    const fin = await this.listVaultTree(R, cur);
    const got = new Map((fin.tree || []).filter((t) => t.type === 'blob').map((t) => [t.path, t.sha]));
    for (const [nm, e] of files) if (got.get(nm) !== e.s) throw new Error(`GitHub stored ${e.p} differently than expected. Nothing was moved; sync again.`);
    if (rcfg) {
      g.devices = VaultLockPlugin.mergeDevices(g.devices || {}, rcfg.devices || {});
      if (rcfg.t > (g.cfgT || 0)) this.adoptRepoConfig(rcfg);
    }
    if (!g.cfgT) g.cfgT = Date.now();
    const repoId = hex(randomBytes(16));
    // 2.1.5: format 3 here (the devices of the previous repository may not all be in the table); the next sync
    // with changes compresses it if every device reads it
    const enc = ghPad(await encryptBytes(this.keys, MANIFEST_FILE, await manifestPlain(repoId, 1, this.cfgForManifest(), files, false, this.listByMe())));
    const t2 = await this.ghOk('POST', `${R}/git/trees`, { base_tree: cur, tree: [await this.manifestEntry(R, enc)] });
    const nc = await this.ghOk('POST', `${R}/git/commits`, { message: this.commitMessage(), tree: t2.sha, parents: st.headSha ? [st.headSha] : [] });
    const bp = branch.split('/').map(encodeURIComponent).join('/');
    const r = await this.gh('PATCH', `${R}/git/refs/heads/${bp}`, { sha: nc.sha, force: false });
    if (r.status < 200 || r.status >= 300) throw new Error('Another device wrote to the new repository at the same time. Sync again.');
    // this device's sync history, now for the new repository: the files that were in sync stay in sync
    const newBase = {};
    for (const [, e] of files) {
      const b = base[e.p];
      if (b && b.r === old.get(e.p)) newBase[e.p] = { l: e.s, r: e.s, e: true };
    }
    g.syncedShas = newBase;
    g.lastCommit = nc.sha;
    g.repoId = repoId;
    g.repoSeq = 1;
    g.lastUp = { t: Date.now(), d: g.deviceId || '', seq: 1, me: true }; // 2.1.7
    g.manifestSha = await gitBlobSha(enc);
    g.syncedRepo = this.repoIdent();
    g.legacyRepo = null;
    this.settings.shaCache = {};
    await this.saveSettings();
    const fromGh = copied.size - fromHere;
    this.log(`moved ${name} → ${g.owner}/${g.repo} (2.0 format): ${copied.size} file(s), ${fromGh} downloaded from ${name}` +
      (skipped.length ? `; NOT copied: ${skipped.join('; ')}` : ''));
    new Notice(
      `Vault Lock: your vault was copied from ${name} to ${g.owner}/${g.repo}, with the names hidden (${copied.size} files, ${fromGh} of them from GitHub). ` +
        (skipped.length
          ? `${skipped.length} file(s) could NOT be copied (${shortList(skipped, 3)}; full list in the close log): keep ${name} until you have checked them.`
          : `When you have checked it, delete ${name} on GitHub (that repository's Settings → Danger Zone): its history still shows the old names.`),
      0
    );
    return { copied: copied.size, fromGitHub: fromGh, skipped };
  }

  // Files on GitHub that the file list does not describe (changed, deleted or added outside Vault Lock).
  reportTamper(list, repaired) {
    if (!list.length) return;
    const all = list.map((t) => `${t.path || t.name} (${t.why})`);
    this.log(`SECURITY: GitHub holds ${list.length} file(s) that its file list does not describe: ${all.join('; ')}`);
    new Notice(
      `Vault Lock: GitHub holds ${list.length} file(s) that do not match the encrypted file list (changed, deleted or added outside Vault Lock): ` +
        `${all.slice(0, 5).join('; ')}${list.length > 5 ? '…' : ''}. They were NOT applied` +
        (repaired ? ', and the repository was put back as the list says' : '') +
        '. If you did not cause this, someone may have changed your repository: review its history on GitHub.',
      0
    );
  }

  /*
   * Two-way sync (3-way merge against the state of the last sync):
   *   - changed only on GitHub -> downloaded (or deleted locally)
   *   - changed only locally   -> uploaded   (or deleted on GitHub)
   *   - changed on both        -> the local version is kept and the GitHub one
   *                               is saved as "file (conflict date).ext"
   * GitHub's state is the one its encrypted file list describes (readRemote), never the bare tree.
   */
  async syncToGitHub(progress) {
    if (!this.canSync()) throw new Error('GitHub is not configured (or the token is missing).');
    if (!this.keys) throw new Error('The vault is locked.');
    if (this.syncing) throw new Error('A sync is already running.');
    this.syncing = true;
    // 2.1.10: notes open in an editor. What you typed is saved before comparing with GitHub (Obsidian saves a
    // moment after typing), and afterwards the editor shows what was downloaded: until 2.1.9 it kept the old
    // text, and Linter or a template saved it back on top of the download when you left the note.
    let viewSnap = null;
    try { await this.saveOpenViews(); viewSnap = this.snapOpenViews(); } catch (_) { viewSnap = null; }
    const seq0 = this.changeSeq;
    const say = (t, d, n) => { this.markSync(t); if (progress) progress(t, d, n); };
    const g = this.settings.github;
    const gate = new ByteGate(this.isMobileLike ? GATE_MOBILE : GATE_DESKTOP);
    try {
      const R = this.repoPath();
      const branch = (g.branch || 'main').trim();
      const branchPath = branch.split('/').map(encodeURIComponent).join('/');

      say('Connecting to GitHub…');
      await this.checkRepoVisibility(R);
      const ident = this.repoIdent();
      let st = await this.readRemoteOrGone(R, branch);
      // Another repository than the one of the last sync (changed in the settings). Coming from a 1.x
      // repository, it is copied into this one if this one is empty; otherwise the history does not apply.
      if (g.syncedRepo && g.syncedRepo !== ident) {
        const legacy = g.legacyRepo && this.repoIdent(g.legacyRepo) === g.syncedRepo ? g.legacyRepo : null;
        if (legacy && !st.manifest && !st.tree.size && !st.other.length) {
          await this.copyFromLegacy(legacy, R, branch, st, say);
          st = await this.readRemoteOrGone(R, branch);
        } else {
          this.log(`repository changed (${g.syncedRepo} → ${ident}): synced like the first time`);
          this.forgetSyncState();
          g.legacyRepo = null;
        }
      }
      // The file list's version only goes up: an older one means the repository was taken back.
      const man = st.manifest;
      if (man && g.repoId === man.repo) {
        if (man.seq < (g.repoSeq || 0) || (man.seq === g.repoSeq && g.manifestSha && g.manifestSha !== st.manifestSha)) {
          const e = new Error(
            `GitHub has an older version of your vault (number ${man.seq}) than the one this device already synced (number ${g.repoSeq}): ` +
              'someone may have taken the repository back to an earlier state. Nothing was synced. ' +
              'If it was you (for example, restoring a copy of the repository), click "Restart sync" in Settings → Vault Lock.'
          );
          e.security = true;
          this.log('SECURITY: ' + e.message);
          throw e;
        }
      } else if (g.repoId) {
        this.forgetSyncState();
        this.log('the repository is new, was emptied or was replaced: synced like the first time');
        new Notice('Vault Lock: the GitHub repository is new, was emptied or was replaced. Syncing like the first time, without deleting anything.', 10000);
      }
      const { remote, hasInit } = st;
      const headSha = st.headSha;
      const baseTree = st.baseTree;
      const remoteAll = new Set(remote.keys());
      const ignoredSet = new Set(st.ignored);
      this.reportIgnored(st.ignored);
      // The repository's settings (the private folders): the same on every device (the most recent change wins).
      const rcfg = st.rcfg;
      let pushCfg = false;
      if (rcfg && rcfg.t > (g.cfgT || 0)) {
        const a = this.adoptRepoConfig(rcfg);
        if (a.priv) new Notice('Vault Lock: the private folders were updated from another device.', 8000);
        this.refreshSettingTab();
      } else if (!rcfg || (g.cfgT || 0) > rcfg.t) {
        if (!g.cfgT) g.cfgT = Date.now();
        pushCfg = true;
      }
      // Devices and their folder rules: the table on GitHub merged with this device's copy
      {
        const rdev = (rcfg && rcfg.devices) || {};
        const merged = VaultLockPlugin.mergeDevices(g.devices || {}, rdev);
        g.devices = merged;
        // 2.1.5: this device reads the compressed file list, and says so in the table (see listZipOk)
        this.announceListFormat();
        if (VaultLockPlugin.devicesKey(merged) !== VaultLockPlugin.devicesKey(rdev)) pushCfg = true;
        const meNow = g.deviceId && merged[g.deviceId] && !merged[g.deviceId].removed ? merged[g.deviceId] : null;
        const twin = meNow && Object.entries(merged).find(([id, e]) => id !== g.deviceId && !e.removed && e.name.toLowerCase() === meNow.name.toLowerCase());
        if (twin && g.twinWarned !== meNow.name) {
          g.twinWarned = meNow.name;
          new Notice(`Vault Lock: another device is also called "${meNow.name}". Rename this one in Settings → Vault Lock → Sync with GitHub → Devices connected to GitHub.`, 12000);
        }
        if (!g.deviceId) {
          const sid = this.savedDeviceId();
          if (sid && merged[sid] && !merged[sid].removed) {
            g.deviceId = sid; // its settings were lost: it is recognized before any rule is applied
            this.log(`this device recognized again as "${merged[sid].name}"`);
          }
        }
        if (g.deviceId && merged[g.deviceId] && merged[g.deviceId].removed) {
          this.saveDeviceId(null);
          g.deviceId = null;
          this.log('this device was removed from the devices list on another device');
          new Notice('Vault Lock: this device was removed from the list of devices on another device. Name it again in Settings → Vault Lock → Sync with GitHub.', 12000);
        }
      }
      this.logIdentity();
      this.migrateExcluded(remoteAll);
      g.remoteFolders = VaultLockPlugin.rootsOf([...remoteAll]);
      g.allowedNew = (g.allowedNew || []).filter((r) => !listHas(g.remoteFolders, r));
      // 2.1.13: before looking for new folders, and before any rule is applied
      if ((await this.followMissedRenames()).length) pushCfg = true;
      // "Only on this device", just set: its files on GitHub are deleted in this sync
      const meDev = this.myDevice();
      let onlyPend = meDev ? meDev.onlyOn.filter((p) => !listHas(g.onlyOnDone, p)) : [];
      if (onlyPend.length) {
        // only a device that has the folder deletes it from GitHub (if it does not, this device is
        // probably not the one that set the rule: nothing is deleted)
        const mine = await this.listFiles();
        const missing = onlyPend.filter((p) => !mine.some((f) => VaultLockPlugin.inFolders(f, [p])));
        for (const p of missing) {
          this.log(`"${p}" is "only on this device" but this device has no files in it: it is NOT deleted from GitHub`);
          g.onlyOnDone = [...(g.onlyOnDone || []), p];
        }
        onlyPend = onlyPend.filter((p) => !listHas(missing, p));
      }
      const forcedDel = onlyPend.length ? [...remote.keys()].filter((p) => VaultLockPlugin.inFolders(p, onlyPend)) : [];
      if (forcedDel.length) this.log(`deleting from GitHub (only on this device): ${onlyPend.join(', ')} — ${forcedDel.length} file(s)`);
      for (const p of [...remote.keys()]) if (this.isSyncExcluded(p)) remote.delete(p);
      const movedFrom = await this.moveRenamedFolders(remote, say); // 2.1.15
      const encOf = () => true; // everything goes to GitHub encrypted
      const oldIdx = st.idx;
      const newIdx = new Map();
      const localC = new Map(); // local creation date of each file
      const cmap = this.settings.ctimes || {};
      // creation date: the oldest one known, never later than the modification date
      const cOf = (p, m, e) => {
        const v = [e && e.c, cmap[p], localC.get(p), m].filter((x) => typeof x === 'number' && x > 0);
        return v.length ? Math.min(...v) : 0;
      };
      const localM = new Map(); // local modification date of each file
      const pulledM = new Map(); // conflict copies: date of the GitHub version

      say('Comparing files…');
      const local = new Map();
      const allFiles = await this.listFiles();
      // New first-level folders of this device: not uploaded until you say so (asked when you are there)
      g.heldNew = this.newRootsAmong(VaultLockPlugin.rootsOf(allFiles), g.remoteFolders);
      if (g.heldNew.length) this.log(`new folders waiting for your answer (not uploaded): ${g.heldNew.join(', ')}`);
      const files = allFiles.filter((f) => !this.isSyncExcluded(f));
      const oldCache = this.settings.shaCache || {};
      const newCache = {};
      const pending = new Set(); // local files left alone in this sync (never deleted on GitHub because of it)
      const big = new Map(); // 2.1.16: files too large to upload -> size: left alone, and never deleted on GitHub because of it
      const damagedL = []; // damaged encrypted notes: never uploaded, restored from GitHub after the sync
      let cmpDone = 0;
      let ckpt = Date.now();
      await runPool(files, IO_PARALLEL, async (rel) => {
        cmpDone++;
        if (cmpDone % 50 === 0 || cmpDone === files.length) say(`Comparing files… ${cmpDone}/${files.length}`, cmpDone, files.length);
        try {
          const st = await this.fsx.stat(rel);
          if (st) localM.set(rel, Math.round(st.mtime));
          if (st && st.ctime > 0) localC.set(rel, Math.round(st.ctime));
          const c = oldCache[rel];
          const want = encOf(rel);
          if (st && c && c.m === st.mtime && c.s === st.size && (c.e !== false) === want) {
            local.set(rel, c.l); // unchanged since last time: not re-read
            newCache[rel] = c;
            return;
          }
          // 2.1.16: a file GitHub does not have and will not get: not even read
          if (!remote.has(rel) && !(g.syncedShas || {})[rel] && (await this.tooBigToUpload(rel, st))) {
            big.set(rel, st.size);
            return;
          }
          const l = await gate.run(st && st.size, async () => {
            const data = await this.ghBytes(rel, want);
            return data ? gitBlobSha(data) : null;
          });
          if (!l) {
            if (this.isPrivate(rel)) pending.add(rel); // plain private note with the folders closed
            return;
          }
          local.set(rel, l);
          if (st) {
            newCache[rel] = { m: st.mtime, s: st.size, l, e: want };
            oldCache[rel] = newCache[rel];
            // 2.1.15: saved from time to time: an interrupted sync does not compare everything again
            if (this.isMobileLike && Date.now() - ckpt > CHECKPOINT_MS) {
              ckpt = Date.now();
              this.settings.shaCache = oldCache;
              await this.saveSettings();
            }
          }
        } catch (e) {
          pending.add(rel); // unreadable now (e.g. another key): left alone
          if (e && e.damaged) damagedL.push(rel);
        }
      });
      for (const k of Object.keys(oldCache)) if (!(k in newCache) && this.isSyncExcluded(k)) newCache[k] = oldCache[k];
      this.settings.shaCache = newCache;

      // Last-sync base: per file, the sha computed here (l) and the one GitHub
      // stores (r). They are compared separately because GitHub may not match the local one.
      const base = g.syncedShas || {};
      const bget = (p) => {
        const v = base[p];
        if (!v) return null;
        return typeof v === 'string' ? { l: v, r: v, e: true } : { ...v, e: v.e !== false };
      };
      const newBase = {};
      const toDownload = [];
      const toUpload = [];
      const toDeleteRemote = [];
      const toDeleteLocal = [];
      const unchangedP = [];
      const all = new Set([...local.keys(), ...remote.keys(), ...Object.keys(base)]);
      // 2.1.16: files changed here that are too large now: GitHub keeps the copy it has
      for (const [p, l] of local) {
        const b = bget(p);
        if ((b && b.l === l) || remote.get(p) === l) continue; // nothing to upload
        const st1 = await this.fsx.stat(p);
        if (await this.tooBigToUpload(p, st1)) big.set(p, st1.size);
      }
      for (const p of all) {
        if (big.has(p)) { const b0 = bget(p); if (b0) newBase[p] = b0; continue; }
        if (ignoredSet.has(p) || pending.has(p)) { const b0 = bget(p); if (b0) newBase[p] = b0; continue; } // not writable here / left alone
        const Lsha = local.get(p);
        const Rsha = remote.get(p);
        const b = bget(p);
        const lc = b ? Lsha !== b.l : Lsha !== undefined;
        const rc = b ? Rsha !== b.r : Rsha !== undefined;
        if (lc && rc && Lsha !== undefined && Lsha === Rsha) {
          // the same copy on both sides (encryption is deterministic): nothing to download or upload
          newBase[p] = { l: Lsha, r: Rsha, e: true };
          unchangedP.push(p);
          continue;
        }
        if (!lc && !rc) {
          if (b && Lsha && Rsha) {
            newBase[p] = b;
            unchangedP.push(p);
          }
          continue;
        }
        if (rc && !lc) {
          if (Rsha) toDownload.push({ path: p, sha: Rsha, target: p });
          else if (Lsha) toDeleteLocal.push(p);
        } else if (lc && !rc) {
          if (Lsha) toUpload.push(p);
          else if (Rsha) toDeleteRemote.push(p);
        } else if (!Lsha && !Rsha) {
          // deleted on both sides
        } else if (!Rsha) {
          toUpload.push(p);
        } else if (!Lsha) {
          toDownload.push({ path: p, sha: Rsha, target: p });
        } else if (SPECIAL.has(p)) {
          toDownload.push({ path: p, sha: Rsha, target: p }); // the GitHub config wins
        } else {
          // 2.1.15: a file of a folder renamed on another device: compared with the last sync under its old name
          if (!b && movedFrom.has(p)) { toDownload.push({ path: p, sha: Rsha, target: p, check: true, lsha: Lsha, b: bget(movedFrom.get(p)), from: movedFrom.get(p) }); continue; }
          // Changed on both sides: compare the content before declaring a conflict.
          toDownload.push({ path: p, sha: Rsha, target: p, check: true, lsha: Lsha, b });
        }
      }

      for (const p of forcedDel) if (!toDeleteRemote.includes(p)) toDeleteRemote.push(p);

      // Safety net: if suddenly more than half of the files are missing on GitHub, nothing is deleted
      // on this device (it may be a repository emptied by hand, not real deletions).
      // 2.1.14: the files of a folder renamed on another device do not count: they are on GitHub under the new name.
      // Renaming several big folders looked like a mass deletion, and the other devices refused to sync.
      const syncedCount = Object.keys(base).length;
      const renamedAway = VaultLockPlugin.renamedOnGitHub(toDeleteLocal, [...remote.keys()].filter((p) => !base[p]));
      if (renamedAway.pairs.length) this.log(`folders renamed on another device: ${renamedAway.pairs.map(([a, b]) => `${a} → ${b}`).join(', ')}`);
      const lostCount = toDeleteLocal.length - renamedAway.n;
      if (lostCount > 10 && lostCount > syncedCount * 0.5) {
        throw new Error(
          `${lostCount} of your ${syncedCount} synced files are missing on GitHub. For safety, nothing was deleted or synced. ` +
            'If you really deleted them on another device, delete them here by hand too. If you emptied or changed the repository, click "Restart sync" in Settings → Vault Lock.'
        );
      }
      let downloaded = 0;
      let conflicts = 0;
      let dn = 0;
      const free = this.conflictFree();
      const fieldsOnly = []; // 2.1.6: changed on both sides, only in fields like "updated": GitHub's copy kept
      const mergedNotes = []; // 2.1.6: changed on both sides in different places: merged
      const canMerge = this.settings.conflictMode !== 'file';
      const suspicious = []; // [path, reason]: not applied
      const heal = new Set(); // ...and replaced on GitHub by this device's copy
      await runPool(toDownload, 4, async (d) => {
        dn++;
        say(`Downloading from GitHub ${dn}/${toDownload.length}…`, dn, toDownload.length);
        await gate.run(st.sizes.get(st.names.get(d.path)), async () => { try {
          const blob = await this.downloadBlob(R, d.sha);
          const remoteEnc = isEncrypted(blob);
          const why = await this.remoteProblem(d.path, blob, remoteEnc, true);
          if (why) {
            suspicious.push([d.path, why]);
            const b0 = bget(d.path);
            if (b0) newBase[d.path] = b0;
            // a file encrypted with another key (password changed on another device) is left alone
            if (local.has(d.path) && why !== OTHER_KEY) heal.add(d.path);
            return;
          }
          if (d.check) {
            let rp = blob;
            if (remoteEnc) {
              try { rp = await this.decryptAny(blob); } catch (_) { rp = null; }
            }
            let same = false;
            let lp = null;
            try { lp = await this.localPlain(d.path); same = rp !== null && bytesEqual(rp, lp); } catch (_) { /* different */ }
            if (same) { newBase[d.path] = { l: d.lsha, r: d.sha, e: encOf(d.path) }; unchangedP.push(d.path); return; }
            // On GitHub only the encryption changed (for example the key of a private folder), not the content: this device's version wins
            const was = d.from || d.path; // 2.1.15: its path at the last sync
            if (d.b && rp !== null && (await gitBlobSha(ghPad(await encryptBytes(this.keyFor(d.path) || this.keys, was, rp)))) === d.b.l) {
              toUpload.push(d.path);
              return;
            }
            // 2.1.15: renamed on another device and not changed here since the last sync: GitHub's copy is just newer
            const untouched = !!d.from && !!d.b && lp !== null && rp !== null &&
              (await gitBlobSha(ghPad(await encryptBytes(this.keyFor(d.path) || this.keys, was, lp)))) === d.b.l;
            // 2.1.6: "Automatically merge": the base is the copy both devices had at the last sync (still on GitHub)
            let mg = null;
            if (!untouched && rp !== null && lp !== null && !onlyFieldsDiffer(d.path, rp, lp, free) && canMerge && d.b && d.b.r && /\.md$/i.test(d.path)) {
              try {
                const bb = await this.downloadBlob(R, d.b.r);
                mg = mergeNote(isEncrypted(bb) ? await this.decryptAny(bb) : bb, lp, rp, free);
              } catch (e) {
                mg = null;
                this.log(`"${d.path}" could not be merged: ${e && e.message}`);
              }
            }
            if (untouched) {
              // downloaded below
            } else if (rp !== null && onlyFieldsDiffer(d.path, rp, lp, free)) {
              // 2.1.6: the two copies differ only in fields such as "updated" or "hash", which Linter and similar
              // plugins rewrite on each device: not a conflict. The copy already on GitHub is kept (below, as a
              // file changed only on GitHub).
              fieldsOnly.push(d.path);
            } else if (mg) {
              mergedNotes.push(d.path);
              if (!bytesEqual(mg, rp)) {
                // the merge here, uploaded in this same sync (if it is GitHub's copy, it is downloaded below)
                if (!bytesEqual(mg, lp)) await this.writePulled(d.path, await encryptBytes(this.keyFor(d.path) || this.keys, d.path, mg), null);
                downloaded++;
                toUpload.push(d.path);
                return;
              }
            } else {
              const alt = this.conflictName(d.path);
              // the conflict copy keeps the date of the GitHub version
              let meta = null;
              const ce = oldIdx.get(d.path);
              if (ce && rp !== null && idxMatch(ce, await gitBlobSha(ghPad(await encryptBytes(this.keyFor(d.path) || this.keys, d.path, rp))))) meta = { m: ce.m };
              await this.writePulled(alt, blob, meta, d.path);
              if (meta) pulledM.set(alt, meta.m);
              conflicts++;
              downloaded++;
              toUpload.push(d.path, alt);
              return;
            }
          }
          const e = oldIdx.get(d.path);
          const l = await this.writePulled(d.target, blob, e);
          downloaded++;
          newBase[d.path] = { l, r: d.sha, e: remoteEnc };
          let m = idxMatch(e, l) ? e.m : 0;
          if (!m) {
            const st = await this.fsx.stat(d.target);
            if (st) m = Math.round(st.mtime);
          }
          if (m) newIdx.set(d.target, { m, h: l.slice(0, IDX_HLEN), c: cOf(d.target, m, e) });
        } catch (e) {
          console.error('[Vault Lock] download', d.path, e);
          const b = bget(d.path);
          if (b) newBase[d.path] = b;
        } });
      });

      for (const p of heal) if (!toUpload.includes(p)) toUpload.push(p);

      for (const p of toDeleteLocal) {
        try { await this.removeLocal(p); } catch (e) { this.log(`could not remove ${p} (deleted on GitHub): ${e.message}`); }
      }
      // 2.1.2: Git keeps files, not folders. A folder emptied on another device (its notes moved or
      // deleted) never arrives as a deletion: the folders that these deletions left empty go too.
      if (toDeleteLocal.length) {
        try {
          const nd = await this.pruneEmptyDirs(toDeleteLocal);
          if (nd) this.log(`${nd} folder(s) left empty by files deleted on GitHub: removed`);
        } catch (e) { this.log('empty folders not removed: ' + e.message); }
      }

      // Files that have not changed: their local date is never touched (Obsidian sets it, or the
      // plugin that rewrites the note). The index keeps the oldest date known for that content,
      // which is the one a device that downloads the note again will get.
      for (const p of unchangedP) {
        const l = newBase[p] && newBase[p].l;
        if (!l) continue;
        const e = oldIdx.get(p);
        const lm = localM.get(p);
        let m = lm;
        if (idxMatch(e, l) && !(lm !== undefined && lm < e.m - MTIME_TOL)) m = e.m;
        if (m) newIdx.set(p, { m, h: l.slice(0, IDX_HLEN), c: cOf(p, m, e) });
      }

      let cur = baseTree;
      let batch = [];
      let size = 0;
      const flush = async () => {
        if (!batch.length) return;
        const r = await this.ghOk('POST', `${R}/git/trees`, cur ? { base_tree: cur, tree: batch } : { tree: batch });
        cur = r.sha;
        batch = [];
        size = 0;
      };
      const uploaded = [];
      let un = 0;
      const UP_CHUNK = 64;
      for (let i = 0; i < toUpload.length; i += UP_CHUNK) {
        const part = toUpload.slice(i, i + UP_CHUNK);
        const prepared = new Array(part.length);
        // prepared in parallel (reading and, if needed, uploading the content)…
        await runPool(part.map((rel, k) => [rel, k]), 4, async ([rel, k]) => {
          const e = encOf(rel);
          let data = null;
          try {
            data = await this.ghBytes(rel, e);
          } catch (err) {
            this.log(`not uploaded (${err.message}): ${rel}`);
            data = null;
          }
          if (!data) return;
          const path = await this.remoteName(rel);
          let entry;
          if (data.length > INLINE_MAX) {
            let b;
            try {
              b = await this.ghOk('POST', `${R}/git/blobs`, { content: toB64(data), encoding: 'base64' });
            } catch (err) {
              if (!tooLargeForGitHub(err)) {
                err.message += ` (uploading ${rel})`;
                throw err;
              }
              // 2.1.16: GitHub refused only this file: the rest goes on
              const st1 = await this.fsx.stat(rel);
              const sz = st1 ? st1.size : data.length;
              if (!this.bigRefused) this.bigRefused = new Map();
              this.bigRefused.set(rel, sz);
              big.set(rel, sz);
              this.log(`GitHub refused ${rel} (${sizeText(sz)}): ${err.message}`);
              const b0 = bget(rel);
              const rs = remote.get(rel);
              // GitHub's copy has already been taken into account (conflict copy, merge): only the upload is missing
              if (rs && !heal.has(rel)) newBase[rel] = { l: b0 ? b0.l : '', r: rs, e: true };
              else if (b0) newBase[rel] = b0;
              return;
            }
            entry = { path, mode: '100644', type: 'blob', sha: b.sha };
          } else {
            entry = { path, mode: '100644', type: 'blob', content: fromUtf8(data) }; // encrypted: plain ASCII
          }
          prepared[k] = { rel, e, entry, len: entry.content ? data.length : 0, l: await gitBlobSha(data) };
        });
        // …and added to the tree in order
        for (const x of prepared) {
          un++;
          say(`Uploading to GitHub ${un}/${toUpload.length}…`, un, toUpload.length);
          if (!x) continue;
          batch.push(x.entry);
          size += x.len;
          uploaded.push([x.rel, x.l, x.e]);
          let um = pulledM.get(x.rel) || localM.get(x.rel);
          if (!um) {
            const st1 = await this.fsx.stat(x.rel);
            if (st1) um = Math.round(st1.mtime);
          }
          if (um) newIdx.set(x.rel, { m: um, h: x.l.slice(0, IDX_HLEN), c: cOf(x.rel, um, oldIdx.get(x.rel)) });
          if (size >= BATCH_BYTES || batch.length >= BATCH_ENTRIES) await flush();
        }
      }
      // 2.1.16: a file renamed or moved here and now too large to upload: its old copy on GitHub is not deleted
      if (big.size) {
        const lastName = (p) => p.slice(p.lastIndexOf('/') + 1).toLowerCase();
        const fresh = [...big].filter(([p]) => !remoteAll.has(p));
        const names = new Set(fresh.map(([p]) => lastName(p)));
        const sizes = new Set(fresh.map(([, n]) => n));
        for (const p of toDeleteRemote.slice()) {
          const c = oldCache[p];
          if (forcedDel.includes(p) || !(names.has(lastName(p)) || (c && sizes.has(c.s)))) continue;
          toDeleteRemote.splice(toDeleteRemote.indexOf(p), 1);
          const b0 = bget(p);
          if (b0) newBase[p] = b0;
          if (c) newCache[p] = c;
          this.log(`kept on GitHub: ${p} (it seems to be here under another name, and that one is too large to upload)`);
        }
      }
      // The file list after this sync: every file on GitHub, also the ones this device does not sync
      const listed = new Map(man ? [...man.files].map(([n, e]) => [n, { ...e }]) : []);
      for (const p of toDeleteRemote) {
        const nm = st.names.get(p) || (await this.remoteName(p));
        listed.delete(nm);
        batch.push({ path: nm, mode: '100644', type: 'blob', sha: null });
        if (batch.length >= BATCH_ENTRIES) await flush();
      }
      const upNames = new Set();
      for (const [rel, l] of uploaded) {
        const nm = await this.remoteName(rel);
        upNames.add(nm);
        listed.set(nm, { p: rel, s: l, m: 0, h: '', c: 0 });
      }
      // real dates: filled in with what was not touched
      const finalPaths = new Set([...remoteAll, ...ignoredSet]);
      for (const p of toDeleteRemote) finalPaths.delete(p);
      for (const [p] of uploaded) finalPaths.add(p);
      for (const p of finalPaths) if (!newIdx.has(p) && oldIdx.has(p)) newIdx.set(p, oldIdx.get(p));
      for (const e of listed.values()) {
        const x = newIdx.get(e.p);
        if (x && x.m > 0 && x.h) Object.assign(e, { m: x.m, h: x.h, c: x.c > 0 ? x.c : 0 });
        else Object.assign(e, { m: 0, h: '', c: 0 });
      }
      // What GitHub holds that the list does not describe: put back as the list says, or removed
      let repaired = 0;
      const upPaths = new Set(uploaded.map(([p]) => p));
      for (const t of st.tamper) {
        if (t.path) {
          if (upPaths.has(t.path) || !listed.has(t.name)) continue; // uploaded again now, or deleted
          if ((await this.gh('GET', `${R}/git/blobs/${t.sha}`)).status !== 200) continue; // the listed copy is gone
          batch.push({ path: t.name, mode: '100644', type: 'blob', sha: t.sha });
          repaired++;
        } else if (!upNames.has(t.name)) {
          batch.push({ path: t.name, mode: '100644', type: 'blob', sha: null });
          repaired++;
        }
      }
      if (hasInit) batch.push({ path: INIT_FILE, mode: '100644', type: 'blob', sha: null });
      await flush();

      let newHead = headSha;
      const cfgOut = pushCfg || !man || !man.cfg ? this.cfgForManifest() : man.cfg;
      if (cur !== baseTree || pushCfg || !man || filesText(listed) !== filesText(man.files)) {
        if (uploaded.length || repaired) {
          // GitHub must hold exactly what the file list will pin
          const fin = await this.listVaultTree(R, cur);
          const got = new Map((fin.tree || []).filter((t) => t.type === 'blob').map((t) => [t.path, t.sha]));
          for (const [rel, l] of uploaded) {
            if (got.get(await this.remoteName(rel)) !== l) throw new Error(`GitHub stored ${rel} differently than expected. Nothing was changed; sync again.`);
          }
        }
        say('Creating commit…');
        const repoId = man ? man.repo : hex(randomBytes(16));
        const seq = (man ? man.seq : 0) + 1;
        const zipList = this.listZipOk(); // 2.1.5: compressed when every device reads it
        const by = this.listByMe();
        const enc = ghPad(await encryptBytes(this.keys, MANIFEST_FILE, await manifestPlain(repoId, seq, cfgOut, listed, zipList, by)));
        const t2 = await this.ghOk('POST', `${R}/git/trees`, cur ? { base_tree: cur, tree: [await this.manifestEntry(R, enc)] } : { tree: [await this.manifestEntry(R, enc)] });
        const nc = await this.ghOk('POST', `${R}/git/commits`, { message: this.commitMessage(), tree: t2.sha, parents: headSha ? [headSha] : [] });
        const r = await this.gh('PATCH', `${R}/git/refs/heads/${branchPath}`, { sha: nc.sha, force: false });
        if (r.status < 200 || r.status >= 300) {
          throw new Error('Another device pushed changes at the same time. Please sync again.');
        }
        newHead = nc.sha;
        g.repoId = repoId;
        g.repoSeq = seq;
        g.manifestSha = await gitBlobSha(enc);
        this.noteListBy({ seq, by }, st, true);
      } else {
        g.repoId = man.repo;
        g.repoSeq = man.seq;
        g.manifestSha = st.manifestSha;
        this.noteListBy(man, st);
      }
      for (const [rel, l, e] of uploaded) newBase[rel] = { l, r: l, e };
      g.syncedRepo = ident;

      const nc = {};
      for (const [p, v] of Object.entries(cmap)) if (this.isSyncExcluded(p)) nc[p] = v;
      for (const [p, e] of newIdx) if (e.c > 0) nc[p] = e.c;
      this.settings.ctimes = nc;
      g.syncedShas = newBase;
      g.lastCommit = newHead;
      g.lastSync = new Date().toISOString();
      this.reportTooBig(big);
      for (const p of onlyPend) {
        if (listHas(g.onlyOnDone, p)) continue;
        g.onlyOnDone = [...(g.onlyOnDone || []), p];
        if (forcedDel.some((f) => VaultLockPlugin.inFolders(f, [p]))) {
          this.log(`"${p}" deleted from GitHub: it is now only on this device`);
          new Notice(`Vault Lock: "${p}" was deleted from GitHub and is now only on this device. Your other devices will ask whether to move their copies to the trash (until then they do not sync it). It still exists in the repository's history.`, 15000);
        }
      }
      const delSet = new Set(toDeleteRemote);
      g.remoteFolders = VaultLockPlugin.rootsOf([...remoteAll].filter((x) => !delSet.has(x)).concat(Object.keys(newBase)));
      g.allowedNew = (g.allowedNew || []).filter((r) => !listHas(g.remoteFolders, r));
      await this.saveSettings();
      await this.applyFolderRules();
      if ((g.heldNew || []).length || this.notOnRequests().length || this.othersOnlyPendingNames().length) this.askOnReturn = true;
      if (conflicts) {
        new Notice(`Vault Lock: ${conflicts} conflict(s). The GitHub version was saved as "… (conflict …)".`, 15000);
      }
      for (const fp of fieldsOnly) this.log(`"${fp}" changed here and on another device only in fields that never cause a conflict (${this.settings.conflictFreeFields}): GitHub's copy kept`);
      for (const fp of mergedNotes) this.log(`"${fp}" changed here and on another device: merged`);
      this.reportSuspicious(suspicious, heal.size);
      this.reportTamper(st.tamper, repaired);
      const waitingPriv = [...pending].filter((p) => this.isPrivate(p) && !damagedL.includes(p));
      if (waitingPriv.length) this.log(`not synced until the private folders are opened: ${waitingPriv.join(', ')}`);
      let restored = 0;
      if (damagedL.length) {
        say('Restoring damaged notes from GitHub…');
        try {
          restored = (await this.restoreDamaged(damagedL, { inSync: true })).ok.length;
        } catch (e) {
          console.error('[Vault Lock] restore damaged notes', e);
        }
      }
      // nothing left pending: until something changes, syncing again would find nothing to upload
      if (!pending.size && !damagedL.length) this.syncedSeq = seq0;
      this.deferredSyncAt = null; // a complete sync: the one left for later by "Quick access" is no longer needed
      if (!this.quitting) this.checkSettingsNews(st.settingsIndexSha);
      return {
        uploaded: uploaded.length,
        downloaded,
        deletedRemote: toDeleteRemote.length,
        deletedLocal: toDeleteLocal.length,
        conflicts,
        fieldsOnly: fieldsOnly.length,
        merged: mergedNotes.length,
        damaged: damagedL.length,
        restored,
        tooBig: big.size,
      };
    } finally {
      if (viewSnap && viewSnap.length) {
        try { await this.refreshSyncedViews(viewSnap); } catch (e) { console.error('[Vault Lock] open notes after sync', e); }
      }
      this.markSync(null);
      this.syncing = false;
    }
  }

  // 2.1.10: the open notes and the text each editor had when the sync started.
  snapOpenViews() {
    const out = [];
    try {
      this.app.workspace.iterateAllLeaves((leaf) => {
        const v = leaf.view;
        if (!v || !v.file || typeof v.getViewData !== 'function' || typeof v.setViewData !== 'function') return;
        if (!/\.md$/i.test(v.file.path)) return;
        out.push({ leaf, rel: v.file.path, text: v.getViewData() });
      });
    } catch (_) { /* ignore */ }
    return out;
  }

  // 2.1.10: after a sync, each open note shows what is on disk now (downloaded, merged), without closing the
  // tab (cursor and scroll stay). If you typed in it during the sync, it is left as you have it: your text is
  // saved as usual, and the next sync compares it.
  async refreshSyncedViews(snap) {
    let n = 0;
    for (const it of snap) {
      try {
        const v = it.leaf.view;
        if (!v || !v.file || v.file.path !== it.rel || typeof v.getViewData !== 'function') continue;
        if (!(await this.fsx.exists(it.rel))) continue;
        const buf = await this.fsx.read(it.rel);
        if (isEncrypted(buf) || looksInjected(buf.subarray(0, 4096))) continue;
        const text = fromUtf8(buf);
        const now = v.getViewData();
        if (now === text) continue;
        if (now !== it.text) {
          this.log(`"${it.rel}" was being edited during the sync: the editor keeps your text`);
          continue;
        }
        v.data = text;
        v.setViewData(text, false);
        n++;
      } catch (e) {
        console.error('[Vault Lock] reload open note after sync', it.rel, e);
      }
    }
    if (n) this.log(`${n} open note(s) now show what the sync brought`);
    return n;
  }

  // Deletes "(conflict …)" copies whose content is identical to the original note.
  async cleanConflictCopies() {
    if (this.status !== 'unlocked') {
      new Notice('Vault Lock: unlock the vault first.');
      return null;
    }
    let removed = 0;
    let kept = 0;
    const free = this.conflictFree();
    for (const rel of await this.listFiles()) {
      const m = rel.match(CONFLICT_RE);
      if (!m) continue;
      const orig = m[1] + (m[2] || '');
      try {
        let gone = false;
        if (await this.fsx.exists(orig)) {
          const a = await this.fsx.read(rel);
          const b = await this.fsx.read(orig);
          gone = bytesEqual(a, b);
          if (!gone) {
            // 2.1.6: compared as text (each copy may be encrypted with its own path), and fields such as
            // "updated" or "hash" do not count
            let pa = null;
            let pb = null;
            try { pa = await this.localPlain(rel); pb = await this.localPlain(orig); } catch (_) { /* different */ }
            gone = !!pa && !!pb && (bytesEqual(pa, pb) || onlyFieldsDiffer(orig, pa, pb, free));
          }
        }
        if (gone) {
          await this.encryptBeforeRemoving(rel);
          await this.fsx.remove(rel);
          removed++;
        } else {
          kept++;
        }
      } catch (_) {
        kept++;
      }
    }
    new Notice(
      `Vault Lock: ${removed} conflict cop${removed === 1 ? 'y' : 'ies'} without real changes removed.` +
        (kept ? ` ${kept} with real changes kept: review them by hand.` : '') +
        (removed ? ' They will also be deleted on GitHub at the next sync.' : ''),
      15000
    );
    return { removed, kept };
  }

  // Forgets the history: the next sync uploads what is here and downloads what is on GitHub, deleting nothing.
  async resetSyncHistory() {
    const g = this.settings.github;
    this.forgetSyncState();
    g.legacyRepo = null; // a 1.x repository is no longer copied into a new one
    g.syncedRepo = null;
    await this.saveSettings();
    new Notice('Vault Lock: sync history restarted. The next sync uploads what is on this device and downloads what is on GitHub, deleting nothing.', 10000);
  }

  // Deletes the GitHub repository (with all its content and history) and leaves the plugin as freshly
  // installed. Notes stay on this device, decrypted. ui.step(i, state, detail) reports each step:
  // 0 password, 1 repository, 2 decrypt, 3 delete on GitHub, 4 internal files, 5 settings.
  async resetGitHubAndPlugin(pw, ui) {
    const step = (i, st, d) => { try { if (ui) ui.step(i, st, d); } catch (_) { /* ignore */ } };
    if (this.busy || this.syncing) throw new Error('Another operation is running. Wait for it to finish and try again.');
    if (this.status !== 'unlocked') throw new Error('Unlock the vault first.');
    const g = this.settings.github;
    const owner = (g.owner || '').trim();
    const repo = (g.repo || '').trim();
    this.busy = true;
    try {
      step(0, 'run');
      const test = await this.verifyPassword(pw);
      if (!test) {
        step(0, 'error');
        throw new Error('Wrong password. Nothing was changed.');
      }
      wipeKeys(test);
      if (!this.keys) this.keys = await this.verifyPassword(pw);
      if (!this.token) await this.loadToken();
      step(0, 'ok');

      step(1, 'run');
      let exists = false;
      if (owner && repo) {
        if (!this.token) {
          step(1, 'error');
          throw new Error('The GitHub token is missing, so the repository cannot be deleted. Nothing was changed.');
        }
        const r = await this.gh('GET', this.repoPath());
        if (r.status >= 200 && r.status < 300) exists = true;
        else if (r.status !== 404) {
          step(1, 'error');
          throw new Error(`GitHub ${r.status}: ${(r.json && r.json.message) || 'error'}. Nothing was changed.`);
        }
      }
      step(1, exists ? 'ok' : 'warn', exists ? '' : 'not found (already deleted, or the token has no access)');

      step(2, 'run');
      if (await this.hasEncryptedFiles(false, true)) {
        const res = await this.decryptAll(pw, (d, t) => step(2, 'run', `${d}/${t}`), { scope: 'all' });
        if (res.failed.length || res.damaged.length) {
          step(2, 'error');
          const dm = res.damaged.length
            ? ` ${res.damaged.length} of them are damaged and their good copy is on GitHub: restore them first ("Restore the current note from GitHub").`
            : '';
          throw new Error(`${res.failed.length + res.damaged.length} file(s) could not be decrypted (details in the console).${dm} Nothing was deleted.`);
        }
      }
      step(2, 'ok');

      step(3, 'run');
      if (exists) {
        const r = await this.gh('DELETE', this.repoPath());
        if (r.status === 403) {
          step(3, 'error');
          throw new Error(
            'GitHub does not allow deleting the repository with this token. On GitHub → Settings → Developer settings → Fine-grained tokens, ' +
              'edit the token and under Repository permissions set "Administration: Read and write"; then try again. ' +
              'Nothing was deleted on GitHub, and the settings were not deleted either.'
          );
        }
        if (r.status !== 204 && r.status !== 404) {
          step(3, 'error');
          throw new Error(`GitHub ${r.status}: ${(r.json && r.json.message) || 'error'}. The settings were not deleted.`);
        }
      }
      step(3, exists ? 'ok' : 'skip');

      step(4, 'run');
      for (const f of [OLD_TFA_FILE, CFG_FILE]) {
        try { if (await this.fsx.exists(f)) await this.fsx.remove(f); } catch (e) { this.log(`could not remove ${f}: ${e.message}`); }
      }
      await this.clearBackups();
      step(4, 'ok');

      step(5, 'run');
      this.forgetRememberedKey();
      wipeKeys(this.keys);
      wipeKeys(this.pkeys);
      this.keys = null;
      this.pkeys = null;
      this.privateOpen = false;
      this.token = null;
      this.settings = defaultSettings();
      await this.saveSettings();
      this.status = 'unconfigured';
      step(5, 'ok');
      return { deleted: exists, repo: owner && repo ? `${owner}/${repo}` : '' };
    } finally {
      this.busy = false;
    }
  }

  syncSummary(r) {
    return `GitHub: ↑${r.uploaded} uploaded, ↓${r.downloaded} downloaded, ${r.deletedRemote + r.deletedLocal} deleted` +
      (r.merged ? `, ${r.merged} merged (changed on two devices)` : '') +
      (r.conflicts ? `, ${r.conflicts} conflict(s)` : '') + (r.restored ? `, ${r.restored} damaged note(s) restored` : '') +
      (r.tooBig ? `, ${r.tooBig} too large (not uploaded)` : '') + '.';
  }

  async cloneFromGitHub(f) {
    if (this.busy) return;
    const owner = (f.owner || '').trim();
    const repo = (f.repo || '').trim();
    const branch = (f.branch || '').trim() || 'main';
    const token = (f.token || '').trim();
    const pw = f.password || '';
    if (!owner || !repo || !token || !pw) return this.renderClone('Fill in all the fields.', f);

    this.busy = true;
    this.renderBusy('Connecting to GitHub…');
    if (this.startupRun) await this.startupRun; // 2.1.7: from the early password screen
    const g = this.settings.github;
    Object.assign(g, { owner, repo, branch, enabled: true });
    this.token = token;
    let prevCfg = null;
    try {
      const R = this.repoPath();
      const headSha = await this.getHead(R, branch);
      if (!headSha) throw new Error('The repository or branch is empty.');
      try { await this.checkRepoVisibility(R); } catch (e) { new Notice('Vault Lock: ' + e.message, 0); }
      let st;
      try {
        st = await this.readRemote(R, branch, { noCreate: true, keys: null });
      } catch (e) {
        if (e.notV3) throw this.formatError(e, true);
        throw e;
      }

      this.setBusyText('Checking password…');
      let keys = null;
      if (st.manifestBlob) {
        let parsed;
        try { parsed = parseEncrypted(st.manifestBlob); } catch (_) { throw new Error('The file list on GitHub is damaged.'); }
        const k = await deriveKeysFor(pw, parsed);
        try {
          await decryptParsed(k, parsed);
        } catch (_) {
          wipeKeys(k);
          throw new Error('Wrong password for the files in that repository.');
        }
        keys = k;
        await this.openManifest(st, keys); // every file is checked against the list
      }
      // Empty repository: the password typed becomes this vault's password
      if (!keys) {
        const weak = passwordProblem(pw);
        if (weak) throw new Error('That repository is empty, so this becomes the vault password. ' + weak);
        keys = await newKeys(pw);
      }
      this.reportIgnored(st.ignored);
      // 2.1.4: every file on GitHub, before this device's rules leave some out (for the devices table)
      const remoteAllPaths = [...st.remote.keys()];
      const remote = st.remote;
      for (const p of [...remote.keys()]) if (this.isSyncExcluded(p)) remote.delete(p);

      if (this.keys && this.keys !== keys) wipeKeys(this.keys);
      prevCfg = { salt: this.settings.salt, verifier: this.settings.verifier, tokenEnc: g.tokenEnc, deviceId: g.deviceId };
      this.keys = keys;
      this.settings.salt = toB64(keys.salt);
      this.settings.verifier = await this.newVerifier(keys);
      await this.setToken(token);
      this.status = 'locked'; // written encrypted, decrypted afterwards

      const mIdx = st.idx;
      const rcfg = st.rcfg;
      this.adoptRepoConfig(rcfg || { t: 0, privateFolders: [] });
      // Which device this is, and which GitHub folders come here (before downloading anything)
      g.devices = VaultLockPlugin.mergeDevices(g.devices || {}, (rcfg && rcfg.devices) || {});
      await this.chooseCloneDevice(VaultLockPlugin.rootsOf([...remote.keys()]));
      this.renderBusy('Downloading…');
      const entries = [...remote].filter(([rel]) => !this.isSyncExcluded(rel));
      const newBase = {};
      const created = [];
      const suspicious = [];
      let n = 0;
      let failed = 0;
      const free = this.conflictFree();
      await runPool(entries, 4, async ([rel, sha]) => {
        n++;
        this.setBusyText(`Downloading ${n}/${entries.length}…`, n, entries.length);
        try {
          const buf = await this.downloadBlob(R, sha);
          const remoteEnc = isEncrypted(buf);
          const why = await this.remoteProblem(rel, buf, remoteEnc);
          if (why) { suspicious.push([rel, why]); return; }
          let remotePlain = buf;
          if (remoteEnc) {
            try { remotePlain = await decryptBuffer(keys, buf); } catch (_) { remotePlain = null; }
          }
          if (await this.fsx.exists(rel)) {
            const existing = await this.fsx.read(rel);
            let same = bytesEqual(existing, buf);
            let fieldsOnlyHere = false;
            if (!same && remotePlain !== null) {
              let lp = existing;
              if (isEncrypted(existing)) {
                try { lp = await decryptBuffer(keys, existing); } catch (_) { lp = null; }
              }
              same = lp !== null && bytesEqual(lp, remotePlain);
              // 2.1.6: different only in fields such as "updated" or "hash": GitHub's copy, without a conflict copy
              fieldsOnlyHere = !same && lp !== null && onlyFieldsDiffer(rel, lp, remotePlain, free);
            }
            if (same && !SPECIAL.has(rel) && remotePlain !== null) {
              // the same note was already here: it is not rewritten and keeps its date
              const l = await gitBlobSha(remoteEnc ? ghPad(await encryptBytes(keys, rel, remotePlain)) : remotePlain);
              newBase[rel] = { l, r: sha, e: remoteEnc };
              return;
            }
            if (!same && !SPECIAL.has(rel) && !fieldsOnlyHere) {
              // the local version differs (or uses another key): keep it aside
              const alt = this.conflictName(rel);
              await this.fsx.rename(rel, alt);
              created.push([alt, rel]);
            }
          }
          const l = await this.writePulled(rel, buf, mIdx.get(rel));
          newBase[rel] = { l, r: sha, e: remoteEnc };
        } catch (e) {
          failed++;
          console.error('[Vault Lock] download', rel, e);
        }
      });
      const nc = {};
      for (const [p, e] of mIdx) if (e.c > 0 && newBase[p]) nc[p] = e.c;
      this.settings.ctimes = nc;
      g.syncedShas = newBase;
      g.lastCommit = headSha;
      g.lastSync = new Date().toISOString();
      // 2.1.4: the first-level folders on GitHub, as a sync keeps them. Up to 2.1.3 they were not kept here,
      // and the devices table showed only the folders of some rule until the next sync.
      g.remoteFolders = VaultLockPlugin.rootsOf(remoteAllPaths);
      g.allowedNew = (g.allowedNew || []).filter((r) => !listHas(g.remoteFolders, r));
      g.repoId = st.manifest ? st.manifest.repo : null;
      g.repoSeq = st.manifest ? st.manifest.seq : 0;
      g.manifestSha = st.manifest ? st.manifestSha : null;
      if (st.manifest) this.noteListBy(st.manifest, st);
      g.syncedRepo = this.repoIdent();
      g.legacyRepo = null;
      this.settings.shaCache = {};
      // (still "changed": the next sync uploads this device to the devices table)
      await this.saveSettings();
      this.reportSuspicious(suspicious, 0);
      this.reportTamper(st.tamper, 0);

      await this.completeClone(pw, failed, Object.keys(newBase).length, created);
    } catch (e) {
      if (!e.cancelled) console.error('[Vault Lock] clone', e);
      if (e.cancelled && prevCfg) {
        // "Back" on the device screens: as before trying
        this.settings.salt = prevCfg.salt;
        this.settings.verifier = prevCfg.verifier;
        g.tokenEnc = prevCfg.tokenEnc;
        g.deviceId = prevCfg.deviceId;
        await this.saveSettings();
      }
      if (this.status !== 'unlocked') {
        wipeKeys(this.keys);
        this.keys = null;
        this.token = null;
        this.status = this.isConfigured() ? 'locked' : 'unconfigured';
      }
      this.renderClone(e.cancelled ? '' : 'Error: ' + e.message, f);
    } finally {
      this.busy = false;
    }
  }

  async completeClone(pw, failed, count, created) {
    this.addRibbons();
    this.setBusyText('Decrypting files…');
    this.watchObsidianLoad();
    let res;
    try {
      res = await this.decryptAll(pw, (d, t) => this.setBusyText(`Decrypting… ${d}/${t}`, d, t));
    } catch (e) {
      this.stopLoadBanner('error');
      throw e;
    }
    // copies set aside that turn out identical once decrypted: removed
    let dropped = 0;
    for (const [alt, orig] of created || []) {
      try {
        if (bytesEqual(await this.fsx.read(alt), await this.fsx.read(orig))) {
          await this.encryptBeforeRemoving(alt);
          await this.fsx.remove(alt);
          dropped++;
        }
      } catch (_) { /* ignore */ }
    }
    if (created && created.length - dropped > 0) {
      new Notice(`Vault Lock: ${created.length - dropped} local note(s) that differ from GitHub were saved as "(conflict …)".`, 12000);
    }
    this.status = 'unlocked';
    this.lastActivity = Date.now();
    this.showLockScreen();
    this.trackObsidianLoad(res.written);
    await this.refreshOpenViews();
    new Notice(`Vault Lock: vault downloaded from GitHub (${count} files).`, 10000);
    if (failed || res.failed.length) {
      new Notice(`Vault Lock: ${failed + res.failed.length} file(s) with errors. Details in the console.`, 15000);
    }
    this.rememberKeysIfAllowed();
    this.refreshSettingTab();
    this.restoreInBackground(res.damaged);
  }

  // ================================================================ devices and folder rules
  // Every device that syncs has an id (random) and a name. The repository keeps, encrypted, the table
  // of devices and their folder rules, so every device sees them and applies its own:
  //   notOn      folders on GitHub that are not on that device. Any device can set them; the device
  //              itself confirms before its copies go to the trash. notOnDone: already removed there.
  //   onlyOn     folders that only that device has (only that device sets them): they are deleted
  //              from GitHub; the other devices stop syncing them and ask whether to trash their copies.
  // Each field has its own time: when two devices change the table, the most recent change of each
  // field wins.

  static newDeviceEntry(name) {
    const t = Date.now();
    return {
      name, nameT: t, notOn: [], notOnT: t, notOnDone: [], notOnDoneT: t, onlyOn: [], onlyOnT: t, removed: false, removedT: 0,
      reads: canInflate() ? LIST_FORMAT_ZIP : 0, readsT: t, // 2.1.5: only this device's own entry is made here
    };
  }

  // Table read from GitHub: only well-formed entries.
  static cleanDevices(d) {
    const out = {};
    if (!d || typeof d !== 'object') return out;
    const arr = (x) => (Array.isArray(x) ? VaultLockPlugin.parseFolders(x.filter((v) => typeof v === 'string').join('\n')) : []);
    const num = (x) => (typeof x === 'number' && x > 0 ? x : 0);
    for (const [id, e] of Object.entries(d)) {
      if (!/^[0-9a-f]{8,32}$/.test(id) || !e || typeof e !== 'object') continue;
      out[id] = {
        name: typeof e.name === 'string' && e.name.trim() ? e.name.trim().slice(0, DEVICE_NAME_MAX) : 'Device',
        nameT: num(e.nameT),
        notOn: arr(e.notOn),
        notOnT: num(e.notOnT),
        notOnDone: arr(e.notOnDone),
        notOnDoneT: num(e.notOnDoneT),
        onlyOn: arr(e.onlyOn),
        onlyOnT: num(e.onlyOnT),
        removed: !!e.removed,
        removedT: num(e.removedT),
        reads: num(e.reads), // 2.1.5 (versions before keep no such field: 0)
        readsT: num(e.readsT),
      };
    }
    return out;
  }

  static mergeDevices(a, b) {
    const out = {};
    const copy = (x) => (x === undefined ? undefined : JSON.parse(JSON.stringify(x)));
    for (const id of new Set([...Object.keys(a || {}), ...Object.keys(b || {})])) {
      const x = (a || {})[id];
      const y = (b || {})[id];
      if (!x || !y) {
        out[id] = copy(x || y);
        if (typeof out[id].reads !== 'number') out[id].reads = 0; // 2.1.5: an entry from before has none
        continue;
      }
      const e = {};
      for (const f of DEVICE_FIELDS) {
        const src = (y[f + 'T'] || 0) > (x[f + 'T'] || 0) ? y : x;
        e[f] = copy(src[f]);
        e[f + 'T'] = src[f + 'T'] || 0;
      }
      if (typeof e.reads !== 'number') e.reads = 0; // 2.1.5: an entry from before has none
      out[id] = e;
    }
    return out;
  }

  // Stable text of a table, to compare two of them.
  static devicesKey(d) {
    return JSON.stringify(Object.keys(d || {}).sort().map((id) => {
      const e = d[id];
      return [id, ...DEVICE_FIELDS.map((f) => [Array.isArray(e[f]) ? [...e[f]].sort() : f === 'reads' ? Number(e[f]) || 0 : e[f], e[f + 'T'] || 0])];
    }));
  }

  // Changes a field of a device entry (it travels to GitHub on the next sync).
  setDeviceField(e, f, v) {
    // 2.1.11: while a question was open (rename this device…), the devices table may have been replaced by a
    // fresh copy (a sync, or the storage measured when the settings open; on a phone that takes seconds).
    // The change then went to the old entry and was lost ("Rename" acted like "Cancel"): it goes to the current one.
    const id = this.devIdMap().get(e);
    const live = id && (this.settings.github.devices || {})[id];
    if (live && live !== e) e = live;
    e[f] = v;
    e[f + 'T'] = Math.max(Date.now(), (e[f + 'T'] || 0) + 1);
    this.changeSeq++;
  }

  // 2.1.15: how far the running sync has got. If the phone closes Obsidian in the middle, the next start says it.
  markSync(text) {
    const now = Date.now();
    const stage = text ? text.replace(/[\d/]+/g, '') : null; // "Downloading 45/878": the same stage, saved once a second
    if (text && stage === this.markStage && now - this.markT < 1000) return;
    this.markStage = stage;
    this.markT = now;
    try {
      if (typeof this.app.saveLocalStorage === 'function') this.app.saveLocalStorage(SYNC_MARK, text ? { t: now, at: text } : null);
    } catch (_) { /* ignore */ }
  }

  interruptedSync() {
    try {
      const m = typeof this.app.loadLocalStorage === 'function' ? this.app.loadLocalStorage(SYNC_MARK) : null;
      return m && typeof m === 'object' && m.at ? m : null;
    } catch (_) {
      return null;
    }
  }

  // This device's id is also kept in Obsidian's storage for this vault (outside the plugin folder), so it
  // is recognized again if the plugin's settings are lost (for example, replacing the plugin folder).
  saveDeviceId(id) {
    try { if (typeof this.app.saveLocalStorage === 'function') this.app.saveLocalStorage(DEVICE_STORE, id || null); } catch (_) { /* ignore */ }
  }

  savedDeviceId() {
    try { if (typeof this.app.loadLocalStorage === 'function') return this.app.loadLocalStorage(DEVICE_STORE) || null; } catch (_) { /* ignore */ }
    return null;
  }

  // Which device this is, in the close log, every time it changes (to follow what the rules did).
  logIdentity() {
    const g = this.settings.github;
    const me = this.myDevice();
    const now = me ? `"${me.name}" (${g.deviceId.slice(0, 6)})` : 'no name';
    if (now === this.loggedIdentity) return;
    this.loggedIdentity = now;
    const all = this.activeDevices().map(([id, e]) => `${e.name} (${id.slice(0, 6)})`).join(', ');
    this.log(`this device: ${now}; devices in the table: ${all || '(none)'}`);
  }

  // ---------------------------------------------------- status bar (2.1.7)
  // The "by" written in the file list: this device and now.
  listByMe() {
    return { d: this.settings.github.deviceId || '', t: Date.now() };
  }

  // Keeps the last change on GitHub as this device knows it. mine: this device just wrote the list.
  // A list written by a version before 2.1.7 has no "by": then the time of GitHub's last commit, device unknown.
  noteListBy(man, st, mine = false) {
    const g = this.settings.github;
    if (!man) return;
    if (mine && man.by) {
      g.lastUp = { t: man.by.t, d: man.by.d, seq: man.seq, me: true };
    } else if (man.by) {
      const me = !!man.by.d && man.by.d === g.deviceId;
      // same list as last time: keep what was known (e.g. "me" for a list this device wrote before it had a name)
      if (!(g.lastUp && g.lastUp.seq === man.seq && g.lastUp.t === man.by.t)) g.lastUp = { t: man.by.t, d: man.by.d, seq: man.seq, me };
    } else if (!g.lastUp || g.lastUp.seq !== man.seq) {
      g.lastUp = { t: (st && st.headDate) || 0, d: '', seq: man.seq, me: false, old: true };
    }
  }

  static whenText(t) {
    const d = new Date(t);
    const hm = d.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' });
    const day = (x) => new Date(x.getFullYear(), x.getMonth(), x.getDate()).getTime();
    const diff = Math.round((day(new Date()) - day(d)) / 86400000);
    if (diff === 0) return `today ${hm}`;
    if (diff === 1) return `yesterday ${hm}`;
    return `${d.toLocaleDateString([], { day: '2-digit', month: '2-digit', year: 'numeric' })} ${hm}`;
  }

  syncBarDevice(u) {
    const g = this.settings.github;
    const e = u.d ? (g.devices || {})[u.d] : null;
    if (u.me || (u.d && u.d === g.deviceId)) return e && e.name ? e.name : 'this device';
    if (e) return e.name;
    return u.old ? 'a device on an older Vault Lock' : 'another device';
  }

  updateSyncBar() {
    if (Platform.isMobile) return; // Obsidian has no status bar on phones and tablets
    try {
      const g = this.settings && this.settings.github;
      const show = !!g && this.syncOn() && this.status !== 'unconfigured';
      if (!show) {
        if (this.syncBarEl) this.syncBarEl.style.display = 'none';
        return;
      }
      if (!this.syncBarEl) {
        this.syncBarEl = this.addStatusBarItem();
        this.syncBarEl.addClass('vault-lock-syncbar');
        this.syncBarEl.setAttribute('data-tooltip-position', 'top');
      }
      const el = this.syncBarEl;
      el.style.display = '';
      const u = g.lastUp;
      const mine = g.lastSync ? 'This device last synced ' + VaultLockPlugin.whenText(Date.parse(g.lastSync)) + '.' : 'This device has not synced yet.';
      let text;
      let tip;
      if (u && u.t > 0) {
        const who = this.syncBarDevice(u);
        const isMe = u.me || (!!u.d && u.d === g.deviceId);
        text = `GitHub: ${VaultLockPlugin.whenText(u.t)} · ${who}`;
        tip = `Last change on GitHub: ${new Date(u.t).toLocaleString()}, from ${who}${isMe && who !== 'this device' ? ' (this device)' : ''}` +
          (u.old ? ' (time of the last commit)' : '') + `.\n${mine}\nUpdated with every sync of this device.`;
      } else if (g.lastSync) {
        text = `GitHub: ${VaultLockPlugin.whenText(Date.parse(g.lastSync))} · this device`;
        tip = `${mine}\nThe device of the last change on GitHub is known after the next sync.`;
      } else {
        text = 'GitHub: not synced yet';
        tip = 'This device has not synced with GitHub yet.';
      }
      if (el.textContent !== text) el.setText(text);
      el.setAttribute('aria-label', tip);
    } catch (_) { /* the status bar is only informative */ }
  }

  myDevice() {
    const g = this.settings.github;
    const e = g.deviceId && (g.devices || {})[g.deviceId];
    if (e) this.devIdMap().set(e, g.deviceId);
    return e && !e.removed ? e : null;
  }

  activeDevices() {
    const out = Object.entries(this.settings.github.devices || {}).filter(([, e]) => !e.removed);
    const m = this.devIdMap();
    for (const [id, e] of out) m.set(e, id);
    return out;
  }

  // 2.1.11: which device each entry handed out belongs to (see setDeviceField).
  devIdMap() {
    if (!this.devIds) this.devIds = new WeakMap();
    return this.devIds;
  }

  deviceName(id) {
    const e = (this.settings.github.devices || {})[id];
    return e ? e.name : 'another device';
  }

  // Folders that only another device has, and that device.
  othersOnlyOwners() {
    const me = this.settings.github.deviceId;
    const out = [];
    for (const [id, e] of this.activeDevices()) if (id !== me) for (const p of e.onlyOn) out.push([p, id]);
    return out;
  }

  othersOnly() {
    return this.othersOnlyOwners().map(([p]) => p);
  }

  // "Not on this device" folders already removed here.
  myNotOnDone() {
    const me = this.myDevice();
    return me ? me.notOn.filter((p) => listHas(me.notOnDone, p)) : [];
  }

  // "Not on this device" set from another device and not answered here yet.
  notOnRequests() {
    const me = this.myDevice();
    if (!me) return [];
    const g = this.settings.github;
    return me.notOn.filter((p) => !listHas(me.notOnDone, p) && !listHas(g.notOnConfirmed, p));
  }

  // Folders that cannot exist on this device (their name is refused here).
  notHere() {
    return [...this.myNotOnDone(), ...this.othersOnly()];
  }

  // Everything this device does not sync.
  syncExcludedList() {
    const g = this.settings.github;
    const me = this.myDevice();
    return [
      ...(g.excludeFolders || []), // list of versions before 1.15 (until this device has a name)
      ...(g.heldNew || []),
      ...(me ? me.onlyOn : []),
      ...this.myNotOnDone(),
      ...this.othersOnly(),
    ];
  }

  // 2.1.15: a folder renamed on another device is renamed here too, instead of downloading it again under the new
  // name and sending the old one to the trash: nothing to download, and the dates of the notes do not change. The
  // comparison that follows checks every file against GitHub's copy, as always. Returns new path -> old path.
  async moveRenamedFolders(remote, say) {
    const from = new Map();
    const g = this.settings.github;
    const base = g.syncedShas || {};
    const missing = Object.keys(base).filter((p) => !remote.has(p) && !this.isSyncExcluded(p));
    if (!missing.length) return from;
    const { pairs } = VaultLockPlugin.renamedOnGitHub(missing, [...remote.keys()].filter((p) => !base[p]));
    if (!pairs.length) return from;
    const files = await this.listFiles();
    const have = new Set(files.map((f) => f.toLowerCase()));
    for (const [old, now] of pairs) {
      const mine = files.filter((f) => f.startsWith(old + '/'));
      const to = (f) => now + f.slice(old.length);
      if (mine.length) {
        say(`Renaming ${old} → ${now}…`);
        let whole = false;
        if (!(await this.fsx.exists(now))) {
          try { await this.fsx.rename(old, now); whole = true; } catch (e) { this.log(`${old} not renamed in one go: ${e.message}`); }
        }
        if (!whole) {
          // part of the new folder is already here (an interrupted sync): only what is missing is moved, and the
          // rest of the old folder is removed below as deleted on GitHub
          for (const f of mine) {
            if (have.has(to(f).toLowerCase())) continue;
            try { await this.fsx.rename(f, to(f)); } catch (e) { this.log(`${f} not moved: ${e.message}`); }
          }
          try { await this.pruneEmptyDirs(mine); } catch (_) { /* ignore */ }
        }
        this.log(`folder renamed on another device: ${old} → ${now} (${mine.length} file(s)${whole ? '' : ', one by one'})`);
      }
      // from the last sync, not from what was moved now: an interrupted sync may have moved them already
      for (const p of Object.keys(base)) if (p.startsWith(old + '/')) from.set(to(p), p);
      this.followRename({ path: now, children: [] }, old); // this device's own lists (local encryption…)
      g.allowedNew = listWithout(g.allowedNew, now);
      this.onVaultRename({ path: now }, old);
      await this.moveBackups(old, now);
    }
    return from;
  }

  // 2.1.14: which first-level folders of the files missing on GitHub are there under another name: at least 80 %
  // of the missing files of the folder (and 3 or more, unless the names are alike: 1-Work, 1_Work) have arrived
  // inside one new folder, with the same path in it. n: how many missing files that explains.
  static renamedOnGitHub(missing, arrived) {
    const group = (paths) => {
      const m = new Map();
      for (const p of paths) {
        const i = p.indexOf('/');
        if (i <= 0) continue;
        const r = p.slice(0, i);
        if (!m.has(r)) m.set(r, new Set());
        m.get(r).add(p.slice(i + 1));
      }
      return m;
    };
    const plain = (x) => x.toLowerCase().replace(/[^\p{L}\p{N}]/gu, '');
    const news = group(arrived);
    const pairs = [];
    let n = 0;
    for (const [old, inside] of group(missing)) {
      let best = null;
      for (const [r, rel] of news) {
        if (pairs.some(([, b]) => b === r)) continue;
        let hits = 0;
        for (const x of inside) if (rel.has(x)) hits++;
        if (hits >= (plain(r) === plain(old) ? 1 : 3) && hits >= inside.size * 0.8 && (!best || hits > best.hits)) best = { r, hits };
      }
      if (best) { pairs.push([old, best.r]); n += best.hits; }
    }
    return { pairs, n };
  }

  // First-level folders of a list of paths (hidden ones aside).
  static rootsOf(paths) {
    const m = new Map();
    for (const p of paths) {
      const i = p.indexOf('/');
      if (i <= 0) continue;
      const r = p.slice(0, i);
      if (r.startsWith('.')) continue;
      if (!m.has(r.toLowerCase())) m.set(r.toLowerCase(), r);
    }
    return [...m.values()].sort((a, b) => a.localeCompare(b));
  }

  // New first-level folders of this device: never synced, not on GitHub, with no rule and no answer yet.
  newRootsAmong(localRoots, remoteRoots) {
    const g = this.settings.github;
    const me = this.myDevice();
    const known = [...(remoteRoots || []), ...VaultLockPlugin.rootsOf(Object.keys(g.syncedShas || {})), ...(g.allowedNew || [])];
    const rules = [...(g.excludeFolders || []), ...(me ? [...me.onlyOn, ...me.notOn] : []), ...this.othersOnly()];
    return localRoots.filter((r) => !listHas(known, r) && !VaultLockPlugin.inFolders(r, rules));
  }

  // Default name offered for this device.
  defaultDeviceName() {
    if (this.isMobileLike) return '';
    try { return require('os').hostname().split('.')[0].slice(0, DEVICE_NAME_MAX); } catch (_) { return ''; }
  }

  // Versions before 1.15 had one list, "Folders excluded from sync". Once this device has a name, each
  // folder becomes "Not on this device" (if GitHub has it) or "Only on this device" (if not), without
  // deleting anything anywhere.
  migrateExcluded(remoteAll) {
    const g = this.settings.github;
    const me = this.myDevice();
    if (!me || !(g.excludeFolders || []).length) return;
    const all = [...remoteAll];
    for (const p of g.excludeFolders) {
      if (all.some((r) => VaultLockPlugin.inFolders(r, [p]))) {
        if (!listHas(me.notOn, p)) this.setDeviceField(me, 'notOn', [...me.notOn, p]);
        if (!listHas(me.notOnDone, p)) this.setDeviceField(me, 'notOnDone', [...me.notOnDone, p]);
      } else {
        if (!listHas(me.onlyOn, p)) this.setDeviceField(me, 'onlyOn', [...me.onlyOn, p]);
        if (!listHas(g.onlyOnDone, p)) g.onlyOnDone = [...(g.onlyOnDone || []), p];
      }
    }
    this.log(`"Folders excluded from sync" moved to the device rules: ${g.excludeFolders.join(', ')}`);
    g.excludeFolders = [];
  }

  // A folder that the rules point to was renamed here: the rules follow it (on every device).
  followRename(f, oldPath) {
    if (!f || !oldPath || !Array.isArray(f.children)) return;
    const g = this.settings.github;
    const np = f.path;
    const lo = oldPath.toLowerCase();
    const map = (list) => (list || []).map((x) => {
      const lx = x.toLowerCase();
      if (lx === lo) return np;
      if (lx.startsWith(lo + '/')) return np + x.slice(oldPath.length);
      return x;
    });
    let changed = false;
    for (const [, e] of Object.entries(g.devices || {})) {
      for (const fld of ['notOn', 'notOnDone', 'onlyOn']) {
        const nl = map(e[fld]);
        if (JSON.stringify(nl) !== JSON.stringify(e[fld])) { this.setDeviceField(e, fld, nl); changed = true; }
      }
    }
    for (const k of ['notOnConfirmed', 'onlyOnDone', 'othersOnlyDone', 'allowedNew', 'heldNew', 'tableRows', 'excludeFolders']) {
      const nl = map(g[k]);
      if (JSON.stringify(nl) !== JSON.stringify(g[k] || [])) { g[k] = nl; changed = true; }
    }
    // 2.1.13: the folders of this device's local encryption too. Until 2.1.12 they kept the old name, and the
    // renamed folder stopped being encrypted on this device (or being private) without a word.
    const s = this.settings;
    const uniq = (l) => l.filter((x, i) => l.findIndex((y) => y.toLowerCase() === x.toLowerCase()) === i);
    for (const k of ['encryptFolders', 'excludeEncrypt', 'privateLocal']) {
      const nl = uniq(map(s[k]));
      if (JSON.stringify(nl) !== JSON.stringify(s[k] || [])) { s[k] = nl; changed = true; }
    }
    if ((s.encryptFolders || []).length) {
      // a private folder moved out of the folders encrypted locally stays encrypted
      for (const x of s.privateLocal || []) {
        if (VaultLockPlugin.inFolders(x, [np]) && !VaultLockPlugin.inFolders(x, s.encryptFolders)) { s.encryptFolders = [...s.encryptFolders, x]; changed = true; }
      }
    }
    {
      const nl = uniq(map(g.privateFolders));
      if (JSON.stringify(nl) !== JSON.stringify(g.privateFolders || [])) { g.privateFolders = nl; this.markRepoConfigChanged(); changed = true; }
    }
    // a synced first-level folder with a new name is not a new folder: it is uploaded without asking
    if (!np.includes('/') && !oldPath.includes('/')) {
      const known = listHas(g.remoteFolders, oldPath) || VaultLockPlugin.rootsOf(Object.keys(g.syncedShas || {})).some((r) => r.toLowerCase() === lo);
      const me = this.myDevice();
      const ruled = me && (listHas(me.onlyOn, np) || listHas(me.notOn, np));
      if (known && !ruled && !listHas(g.allowedNew, np)) { g.allowedNew = [...(g.allowedNew || []), np]; changed = true; }
    }
    if (changed) {
      this.log(`folder rules follow the renamed folder: ${oldPath} → ${np}`);
      this.lastSettingsBackup = 0; // 2.1.13: also in the spare copy now, not in up to 5 minutes
      this.saveSettings();
      this.refreshSettingTab();
    }
  }

  // 2.1.13: first-level folders renamed without Obsidian telling (in the file explorer, with Obsidian closed, or
  // with the settings back from a spare copy older than the rename). The old one has no files left here and the
  // new one, not on GitHub yet, has the same notes inside: it is the same folder, so the rules and the dates
  // follow it, and it is not asked about as a new one. For a folder "Only on this device", the same name written
  // differently (1-Work, 1_Work) is enough: a mistake there only leaves a folder without uploading.
  async followMissedRenames() {
    const g = this.settings.github;
    const s = this.settings;
    const me = this.myDevice();
    const byRoot = new Map(); // first-level folder (lower case) -> { name, rel: paths inside it }
    for (const f of await this.listFiles()) {
      const i = f.indexOf('/');
      if (i <= 0 || f[0] === '.') continue;
      const k = f.slice(0, i).toLowerCase();
      if (!byRoot.has(k)) byRoot.set(k, { name: f.slice(0, i), rel: new Set() });
      byRoot.get(k).rel.add(f.slice(i + 1));
    }
    const recs = [g.syncedShas, s.ctimes, s.backupShas].map((m) => Object.keys(m || {}));
    const synced = VaultLockPlugin.rootsOf(recs[0]);
    const only = me ? me.onlyOn.map((p) => p.split('/')[0]) : [];
    const absent = [...(me ? me.notOn : []), ...this.othersOnly()]; // not here because of a rule: not renamed
    const olds = [...new Map([...only, ...synced].map((x) => [x.toLowerCase(), x])).values()]
      .filter((r) => !byRoot.has(r.toLowerCase()) && !listHas(absent, r));
    const news = [...byRoot.values()].filter((n) => !listHas(g.remoteFolders, n.name) && !listHas(synced, n.name) &&
      !(me && listHas(me.onlyOn, n.name)) && !listHas(absent, n.name));
    if (!olds.length || !news.length) return [];
    const plain = (x) => x.toLowerCase().replace(/[^\p{L}\p{N}]/gu, '');
    const same = (old, n) => {
      const alike = plain(old) === plain(n.name);
      if (alike && listHas(only, old)) return true;
      const pre = old.toLowerCase() + '/';
      return recs.some((keys) => {
        const inside = keys.filter((k) => k.toLowerCase().startsWith(pre)).map((k) => k.slice(pre.length));
        const hits = inside.filter((r) => n.rel.has(r)).length;
        return hits >= (alike ? 1 : 3) && hits >= inside.length * 0.8;
      });
    };
    const done = [];
    for (const old of olds) {
      const cand = news.filter((n) => !done.some((d) => d[1] === n.name) && same(old, n));
      const best = cand.length > 1 ? cand.filter((n) => plain(n.name) === plain(old)) : cand;
      if (best.length !== 1) continue; // none, or not clear which one: asked as a new folder
      const np = best[0].name;
      this.log(`"${old}" is no longer here and "${np}" has its notes: treated as renamed`);
      this.followRename({ path: np, children: [] }, old);
      if (me && listHas((this.myDevice() || me).onlyOn, np)) g.allowedNew = listWithout(g.allowedNew, np);
      g.heldNew = listWithout(g.heldNew, np);
      this.onVaultRename({ path: np }, old);
      await this.moveBackups(old, np);
      done.push([old, np]);
    }
    // 2.1.14: told once (it is checked when asking the questions and again in the sync itself)
    if (!this.renamesTold) this.renamesTold = new Set();
    const fresh = done.filter((d) => !this.renamesTold.has(d.join('\n')));
    if (fresh.length) {
      for (const d of fresh) this.renamesTold.add(d.join('\n'));
      const kept = fresh.filter(([, np]) => listHas((this.myDevice() || { onlyOn: [] }).onlyOn, np)).map(([, np]) => `"${np}"`);
      new Notice(`Vault Lock: renamed folder${fresh.length > 1 ? 's' : ''} recognized: ${fresh.map(([a, b]) => `"${a}" → "${b}"`).join(', ')}. The folder rules follow the new name` +
        (kept.length ? `; ${kept.join(', ')} still only on this device.` : '.'), 15000);
      await this.saveSettings();
      this.refreshSettingTab();
    }
    return done;
  }

  // A folder that is not synced on this device cannot be created here with that name (rule of the
  // devices table). Obsidian does not let a plugin refuse it: the change is undone right after.
  // Returns true if a rename is being undone.
  guardFolderName(f, oldPath) {
    const path = f && f.path;
    if (!path || this.status !== 'unlocked') return false;
    const sw = this.selfWrites.get(path);
    if (sw && Date.now() - sw.t < SELF_WRITE_MS) return false;
    const list = this.notHere();
    if (!list.length || !VaultLockPlugin.inFolders(path, list)) return false;
    if (oldPath && VaultLockPlugin.inFolders(oldPath, list)) return false; // it was already inside
    const rule = list.find((x) => VaultLockPlugin.inFolders(path, [x]));
    const owner = this.othersOnlyOwners().find(([p]) => p.toLowerCase() === rule.toLowerCase());
    const why = `"${rule}" is not synced on this device (${owner ? 'it is only on ' + this.deviceName(owner[1]) : 'it stays on GitHub'}). Use another name.`;
    const isFolder = Array.isArray(f.children);
    if (oldPath) {
      // renamed or moved into it: back to where it was
      this.revertingRename = { from: path, to: oldPath, t: Date.now() };
      Promise.resolve()
        .then(() => this.app.fileManager.renameFile(f, oldPath))
        .then(() => new Notice('Vault Lock: ' + why, 10000))
        .catch((e) => new Notice('Vault Lock: ' + why + ' (could not undo it: ' + e.message + ')', 12000));
      return true;
    }
    if (isFolder && !f.children.length) {
      Promise.resolve()
        .then(() => this.app.vault.delete(f, true))
        .then(() => new Notice('Vault Lock: ' + why, 10000))
        .catch(() => new Notice('Vault Lock: ' + why, 10000));
      return false;
    }
    // a note created there (by you or by another plugin) is left alone, but it is not synced
    const k = rule.toLowerCase();
    if (!this.guardWarned) this.guardWarned = new Set();
    if (this.guardWarned.has(k)) return false;
    this.guardWarned.add(k);
    new Notice(`Vault Lock: "${path}" is inside "${rule}", which is not synced on this device. Move it to another folder; otherwise it stays only here.`, 12000);
    return false;
  }

  // Folders whose files this device must never remove because of a rule: its own "Only on this device"
  // folders (they are not anywhere else).
  protectedHere() {
    const me = this.myDevice();
    return me ? me.onlyOn.slice() : [];
  }

  // A file removed by a rule also leaves the sync history: otherwise, if the folder came back to this
  // device, its absence here would look like a deletion and it would be deleted on GitHub.
  forgetSynced(f) {
    const g = this.settings.github;
    if (g.syncedShas) delete g.syncedShas[f];
    if (this.settings.shaCache) delete this.settings.shaCache[f];
    if (this.settings.ctimes) delete this.settings.ctimes[f];
  }

  // Removes a folder left empty (and its empty subfolders), never anything inside it.
  async removeEmptyFolder(p) {
    if (!this.fsx.isNode || typeof this.fsx.rmdirIfEmpty !== 'function') {
      try { if (await this.fsx.exists(p)) { const left = (await this.listFiles()).some((f) => VaultLockPlugin.inFolders(f, [p])); if (!left) await this.fsx.removeDir(p); } } catch (_) { /* ignore */ }
      return;
    }
    const walk = async (rel) => {
      let names = [];
      try { names = await fs.promises.readdir(this.fsx.abs(rel)); } catch (_) { return; }
      for (const n of names) {
        try { if ((await fs.promises.stat(this.fsx.abs(rel + '/' + n))).isDirectory()) await walk(rel + '/' + n); } catch (_) { /* ignore */ }
      }
      await this.fsx.rmdirIfEmpty(rel);
    };
    await walk(p);
  }

  // After a complete sync: "Not on this device" folders confirmed here leave this device.
  // Only files that are exactly as on GitHub are removed (to the trash), and never anything inside this
  // device's own "Only on this device" folders. Folders only on another device are NOT removed here:
  // they are asked (askPendingQuestions).
  async applyFolderRules() {
    const g = this.settings.github;
    const me = this.myDevice();
    g.othersOnlyDone = (g.othersOnlyDone || []).filter((p) => listHas(this.othersOnly(), p));
    if (this.othersOnlyPendingNames().length) this.askOnReturn = true;
    if (!(g.notOnConfirmed || []).length) return;
    const files = await this.listFiles();
    const base = g.syncedShas || {};
    const cache = this.settings.shaCache || {};
    const protect = this.protectedHere();
    const msgs = [];
    // the same version as on GitHub? (only then is it removed)
    const isSynced = async (f) => {
      const b = base[f];
      if (!b) return false;
      const st = await this.fsx.stat(f);
      const c = cache[f];
      if (st && c && c.m === st.mtime && c.s === st.size && c.l === b.l) return true;
      try {
        const d = await this.ghBytes(f, true);
        return !!d && (await gitBlobSha(d)) === b.l;
      } catch (_) {
        return false;
      }
    };
    for (const p of [...(g.notOnConfirmed || [])]) {
      if (!me || !listHas(me.notOn, p)) { g.notOnConfirmed = listWithout(g.notOnConfirmed, p); continue; } // withdrawn meanwhile
      if (VaultLockPlugin.inFolders(p, protect) || protect.some((x) => VaultLockPlugin.inFolders(x, [p]))) {
        // it overlaps a folder that is only on this device: nothing is removed
        g.notOnConfirmed = listWithout(g.notOnConfirmed, p);
        this.log(`"${p}" not removed: it overlaps a folder that is only on this device (${protect.join(', ')})`);
        continue;
      }
      const under = files.filter((f) => VaultLockPlugin.inFolders(f, [p]) && !VaultLockPlugin.inFolders(f, protect));
      this.log(`"Not on this device" confirmed for "${p}": removing its ${under.length} synced file(s) from this device`);
      const kept = [];
      let n = 0;
      for (const f of under) {
        if (!(await isSynced(f))) { kept.push(f); continue; }
        try {
          await this.removeLocal(f, { rule: true });
          this.forgetSynced(f);
          await this.removeBackup(f);
          n++;
        } catch (e) {
          this.log(`"${p}": could not remove ${f}: ${e.message}`);
          kept.push(f);
        }
      }
      if (!kept.length) {
        await this.removeEmptyFolder(p);
        g.notOnConfirmed = listWithout(g.notOnConfirmed, p);
        if (!listHas(me.notOnDone, p)) this.setDeviceField(me, 'notOnDone', [...me.notOnDone, p]);
        msgs.push(`"${p}" was removed from this device (${n} file${n === 1 ? '' : 's'} moved to the trash). It stays on GitHub.`);
      } else {
        msgs.push(`"${p}": ${kept.length} file${kept.length === 1 ? '' : 's'} with changes that are not on GitHub yet stay here for now (${kept.slice(0, 3).join(', ')}${kept.length > 3 ? '…' : ''}); they are uploaded and removed on the next sync.`);
      }
    }
    for (const m of msgs) this.log(m);
    if (msgs.length) new Notice('Vault Lock: ' + msgs.join(' '), 15000);
    await this.saveSettings();
  }

  // Folders only on another device that this device has not answered about yet.
  othersOnlyPendingNames() {
    if (!this.myDevice()) return []; // a device without a name does not know whether it is that device
    const g = this.settings.github;
    return this.othersOnlyOwners().filter(([p]) => !listHas(g.othersOnlyDone, p));
  }

  // "Only on <another device>": this device's copies go to the trash only if you say so.
  // (Until then they are not synced.) Returns whether something changed.
  async confirmOthersOnly(pending) {
    const g = this.settings.github;
    let files = [];
    try { files = await this.listFiles(); } catch (_) { /* ignore */ }
    const protect = this.protectedHere();
    const count = (p) => files.filter((f) => VaultLockPlugin.inFolders(f, [p]) && !VaultLockPlugin.inFolders(f, protect)).length;
    const withFiles = pending.filter(([p]) => count(p) > 0);
    // nothing here: nothing to ask
    for (const [p] of pending) if (!count(p) && !listHas(g.othersOnlyDone, p)) g.othersOnlyDone = [...(g.othersOnlyDone || []), p];
    if (!withFiles.length) return pending.length > 0;
    const r = await this.askScreen({
      icon: '📦',
      title: 'Folders now only on another device',
      text: [
        'On another device, these folders were set as "Only on this device". This device still has a copy.',
        'Ticked: the copy here goes to the trash. Unticked: it stays here, but it is not synced.',
        `If this device is actually that one (for example, after reinstalling), untick them.`,
      ],
      items: withFiles.map(([p, owner]) => ({ key: p, label: p, checked: true, hint: `${count(p)} file${count(p) === 1 ? '' : 's'} · only on ${this.deviceName(owner)}` })),
      onText: '🗑️ Move to the trash',
      offText: '💻 Keep here',
      buttons: [
        { text: 'Apply', value: 'ok', warning: true },
        { text: 'Ask me later', value: 'later' },
      ],
    });
    if (r.value !== 'superseded') this.endQuestions();
    if (r.value !== 'ok') return false;
    const msgs = [];
    for (const [p, owner] of withFiles) {
      if (r.checked.includes(p)) {
        const under = files.filter((f) => VaultLockPlugin.inFolders(f, [p]) && !VaultLockPlugin.inFolders(f, protect));
        this.log(`"${p}" is only on ${this.deviceName(owner)}: moving this device's ${under.length} file(s) to the trash (confirmed)`);
        let n = 0;
        for (const f of under) {
          try { await this.removeLocal(f, { rule: true }); this.forgetSynced(f); await this.removeBackup(f); n++; } catch (e) { this.log(`"${p}": could not remove ${f}: ${e.message}`); }
        }
        await this.removeEmptyFolder(p);
        msgs.push(`"${p}": ${n} file${n === 1 ? '' : 's'} moved to the trash.`);
      } else {
        this.log(`"${p}" is only on ${this.deviceName(owner)}: this device keeps its copy (not synced)`);
      }
      if (!listHas(g.othersOnlyDone, p)) g.othersOnlyDone = [...(g.othersOnlyDone || []), p];
    }
    if (msgs.length) new Notice('Vault Lock: ' + msgs.join(' '), 12000);
    return true;
  }

  // ------------------------------------------------ questions (never during an automatic sync)
  // A question on Vault Lock's own screen. o: { icon, title, text, items: [{ key, label, checked, hint }],
  // input: { label, placeholder, value, rows }, warn, buttons: [{ text, value, cta, warning }], validate }.
  // Resolves { value, checked: [keys], input }.
  askScreen(o) {
    // a question still open (for example, hidden behind another window) is answered "cancel" first
    if (this.askCancel) {
      const c = this.askCancel;
      this.askCancel = null;
      c();
    }
    return new Promise((resolve) => {
      // In the window you are using: the settings can be a window of their own (Obsidian 1.15), and a
      // question drawn in the main window would stay hidden behind it.
      const doc = o.doc || this.askDoc || this.activeDoc();
      // 2.1.12: with Obsidian's settings open as a window inside the app (phones and tablets always), the
      // question goes inside it. Drawn outside, Obsidian kept the focus in the settings and the text field
      // could not be typed in (on the iPhone, "Rename this device" sent the old name: it looked like "Cancel").
      const host = doc === document ? this.settingsHost() : null;
      let wrap = null;
      let box;
      if (doc === document && !host) {
        box = this.overlayBox();
      } else {
        wrap = (host || doc.body).createDiv({ cls: 'vault-lock-overlay vault-lock-ask-window' + (host ? ' vault-lock-ask-in-settings' : '') });
        box = wrap.createDiv({ cls: 'vault-lock-box' });
        wrap.addEventListener('keydown', (e) => {
          if (e.key === 'Enter' && submit && !(e.target && e.target.tagName === 'TEXTAREA')) {
            e.preventDefault();
            submit();
          }
        });
      }
      box.addClass('vault-lock-ask');
      if (o.icon) box.createDiv({ cls: 'vault-lock-icon', text: o.icon });
      box.createEl('h2', { text: o.title });
      for (const t of [].concat(o.text || []).filter(Boolean)) box.createEl('p', { cls: 'vault-lock-info', text: t });
      const boxes = [];
      if (o.items && o.items.length) {
        // one row per item: the box right next to its name, and on the right what will happen to it
        const list = box.createDiv({ cls: 'vault-lock-checklist' });
        for (const it of o.items) {
          const row = list.createEl('label', { cls: 'vault-lock-check' });
          const cb = row.createEl('input', { attr: { type: 'checkbox' } });
          cb.checked = it.checked !== false;
          const name = row.createSpan({ cls: 'vault-lock-check-name', text: it.label });
          if (it.hint) name.createSpan({ cls: 'vault-lock-hint', text: ' · ' + it.hint });
          if (o.onText || o.offText) {
            const st = row.createSpan({ cls: 'vault-lock-check-state' });
            const show = () => {
              st.setText(cb.checked ? o.onText || '' : o.offText || '');
              st.toggleClass('is-off', !cb.checked);
            };
            show();
            cb.addEventListener('change', show);
          }
          boxes.push([it.key, cb]);
        }
      }
      let input = null;
      if (o.input) {
        if (o.input.label) box.createEl('p', { cls: 'vault-lock-info', text: o.input.label });
        input = o.input.rows
          ? box.createEl('textarea', { attr: { rows: String(o.input.rows), placeholder: o.input.placeholder || '' } })
          : box.createEl('input', { attr: { type: 'text', placeholder: o.input.placeholder || '' } });
        input.value = o.input.value || '';
      }
      if (o.warn) box.createEl('p', { cls: 'vault-lock-warning', text: o.warn });
      const err = box.createEl('p', { cls: 'vault-lock-error', text: '' });
      const btns = box.createDiv({ cls: 'vault-lock-choices' });
      let done = false;
      const finish = (value, force) => {
        if (done) return;
        const res = { value, checked: boxes.filter(([, cb]) => cb.checked).map(([k]) => k), input: input ? String(input.value || '') : '' };
        const e = !force && o.validate ? o.validate(res) : null;
        if (e) { err.setText(e); return; }
        done = true;
        if (this.askCancel === cancel) this.askCancel = null;
        if (wrap) wrap.remove();
        resolve(res);
      };
      const cancel = () => finish('superseded', true);
      this.askCancel = cancel;
      for (const b of o.buttons) {
        const el = btns.createEl('button', { text: b.text, cls: b.cta ? 'mod-cta' : b.warning ? 'mod-warning' : '' });
        el.addEventListener('click', () => finish(b.value));
      }
      const def = o.buttons.find((b) => b.cta);
      const submit = def && !(o.input && o.input.rows) ? () => finish(def.value) : null;
      if (!wrap) this.overlaySubmit = submit;
      if (input) setTimeout(() => { try { input.focus(); } catch (_) { /* ignore */ } }, 50);
    });
  }

  // 2.1.12: the settings window, when it is open inside the main window (a modal); otherwise null.
  settingsHost() {
    try {
      const s = this.app && this.app.setting;
      const el = s && s.containerEl;
      if (el && el.isConnected && el.ownerDocument === document) return el;
    } catch (_) { /* ignore */ }
    return null;
  }

  // The document of the window you are using (Obsidian's activeDocument; the main one otherwise).
  activeDoc() {
    try {
      // eslint-disable-next-line no-undef
      if (typeof activeDocument !== 'undefined' && activeDocument && activeDocument.body) return activeDocument;
    } catch (_) { /* ignore */ }
    return document;
  }

  // "Download vault from GitHub": the name of this device (or the device it was, if reinstalled) and the
  // GitHub folders that come here. "Back" on the first screen cancels the download.
  async chooseCloneDevice(roots) {
    const g = this.settings.github;
    for (;;) {
      const nm = await this.askDeviceName({ back: true, title: 'Name this device' });
      if (!nm) {
        const e = new Error('cancelled');
        e.cancelled = true;
        throw e;
      }
      const old = nm.id ? g.devices[nm.id] : null;
      const lost = old && old.onlyOn.length
        ? `"${old.name}" had folders that were only on it (${old.onlyOn.join(', ')}): they are not on GitHub, so they cannot be downloaded.`
        : '';
      const f = roots.length ? await this.askDeviceFolders({ roots, preset: old ? old.notOn : [], clone: true, extraText: lost }) : { notOn: old ? old.notOn : [] };
      if (!f) continue; // back to the name
      let id = nm.id;
      if (!id || !g.devices[id]) {
        id = hex(randomBytes(8));
        g.devices[id] = VaultLockPlugin.newDeviceEntry(nm.name);
      } else if (g.devices[id].removed) {
        this.setDeviceField(g.devices[id], 'removed', false);
      }
      const me = g.devices[id];
      g.deviceId = id;
      this.saveDeviceId(id);
      this.logIdentity();
      this.setDeviceField(me, 'notOn', f.notOn);
      this.setDeviceField(me, 'notOnDone', f.notOn.slice()); // nothing here to remove
      g.notOnConfirmed = [];
      g.onlyOnDone = me.onlyOn.slice();
      g.othersOnlyDone = this.othersOnly();
      this.log(`this device is "${me.name}"; not here: ${f.notOn.join(', ') || '(nothing)'}`);
      return me;
    }
  }

  // Back to what was on screen before the questions.
  endQuestions() {
    if (!this.busy) this.showLockScreen();
  }

  // Name of this device: a new one, or one already in the table (reinstalled). null = later / back.
  async askDeviceName(opts = {}) {
    const devs = this.activeDevices().filter(([id]) => id !== this.settings.github.deviceId);
    // a device whose "Only on this device" folders are here is very probably this one
    let likely = [];
    if (!opts.rename && devs.length) {
      try {
        const files = await this.listFiles();
        likely = devs.filter(([, e]) => e.onlyOn.some((p) => files.some((f) => VaultLockPlugin.inFolders(f, [p])))).map(([id]) => id);
      } catch (_) { /* ignore */ }
    }
    const r = await this.askScreen({
      icon: '💻',
      title: opts.title || 'Name this device',
      text: [
        'GitHub keeps one list of your devices and of which folders go to each one. Give this device a name, for example "Work PC" or "iPhone".',
        devs.length && !opts.rename ? 'Reinstalled on a device that was already connected? Pick it below to keep its folders.' : '',
        likely.length === 1
          ? `This looks like "${this.deviceName(likely[0])}": the folders that are only on that device are here. If so, pick it; as a new device, those folders would be another device's.`
          : '',
        opts.offline
          ? 'GitHub is not connected yet, so your other devices cannot be listed here: the name is added to the table on the first sync. If this device was already connected before (a reinstall), connect GitHub first and name it then, to pick it from the list.'
          : '',
      ],
      input: { placeholder: 'Device name', value: opts.value !== undefined ? opts.value : this.defaultDeviceName() },
      buttons: [
        { text: opts.rename ? 'Rename' : 'Accept', value: 'ok', cta: likely.length !== 1 },
        ...(opts.rename ? [] : devs.map(([id, e]) => ({ text: `This is "${e.name}"`, value: 'pick:' + id, cta: likely.length === 1 && likely[0] === id }))),
        ...(opts.later ? [{ text: 'Later', value: 'later' }] : []),
        ...(opts.back ? [{ text: 'Back', value: 'back' }] : []),
        ...(opts.rename ? [{ text: 'Cancel', value: 'back' }] : []),
      ],
      validate: (res) => {
        if (res.value !== 'ok') return null;
        const n = res.input.trim();
        if (!n) return 'Type a name.';
        if (n.length > DEVICE_NAME_MAX) return `At most ${DEVICE_NAME_MAX} characters.`;
        if (devs.some(([, e]) => e.name.toLowerCase() === n.toLowerCase())) {
          return `There is already a device called "${n}".` + (opts.rename ? '' : ' If this is that device, pick it below.');
        }
        return null;
      },
    });
    if (r.value === 'ok') return { name: r.input.trim(), id: null };
    if (r.value.startsWith('pick:')) return { id: r.value.slice(5) };
    return null;
  }

  // Which GitHub folders come to this device. Resolves { notOn } or null (back / later).
  async askDeviceFolders({ roots, preset, clone, extraText }) {
    const presetRoots = (preset || []).filter((p) => !p.includes('/'));
    const presetSub = (preset || []).filter((p) => p.includes('/'));
    const r = await this.askScreen({
      icon: '📁',
      title: 'Folders on this device',
      text: [
        clone
          ? 'These are the folders on GitHub. Untick the ones you do not want on this device: they are not downloaded here, and they stay on GitHub and on your other devices. All ticked = everything.'
          : 'These are the folders on GitHub. Untick the ones you do not want on this device: after the next sync, their notes here go to the trash (first your changes are uploaded). They stay on GitHub and on your other devices.',
        extraText,
      ],
      items: roots.map((f) => ({ key: f, label: f, checked: !listHas(presetRoots, f) })),
      onText: '✓ On this device',
      offText: '— Not on this device',
      input: { label: 'Subfolders that should not be on this device either (optional, one per line):', placeholder: 'Work/Clients', value: presetSub.join('\n'), rows: 2 },
      buttons: [
        { text: clone ? 'Download' : 'Continue', value: 'ok', cta: true },
        { text: clone ? 'Back' : 'Later', value: 'back' },
      ],
    });
    if (r.value !== 'ok') return null;
    const notOn = [...roots.filter((f) => !r.checked.includes(f)), ...VaultLockPlugin.parseFolders(r.input)];
    return { notOn: [...new Map(notOn.map((x) => [x.toLowerCase(), x])).values()] };
  }

  // "Not on this device": confirms removing the copies here (after uploading what changed).
  // own: you have just set it (Cancel undoes it); otherwise set from another device ("Later" leaves it pending).
  // Returns whether something changed.
  async confirmNotOnHere(paths, own) {
    const g = this.settings.github;
    const me = this.myDevice();
    if (!me || !paths.length) return false;
    let files = [];
    try { files = await this.listFiles(); } catch (_) { /* ignore */ }
    const count = (p) => files.filter((f) => VaultLockPlugin.inFolders(f, [p])).length;
    const r = await this.askScreen({
      icon: '🗑️',
      title: 'Remove from this device?',
      text: [
        own ? '' : 'On another device, these folders were set as "Not on this device" for this one:',
        'Ticked folders: first your changes are uploaded to GitHub, then their notes on this device go to the trash. They stay on GitHub and on your other devices.',
        'Unticked folders stay here and keep syncing.',
      ],
      items: paths.map((p) => ({ key: p, label: p, checked: true, hint: `${count(p)} file${count(p) === 1 ? '' : 's'}` })),
      onText: '🗑️ Remove from this device',
      offText: '✓ Keep here',
      buttons: [
        { text: 'Remove the ticked ones', value: 'ok', warning: true },
        { text: own ? 'Cancel' : 'Ask me later', value: 'later' },
      ],
    });
    if (r.value !== 'superseded') this.endQuestions();
    if (r.value !== 'ok') return false; // own: nothing was added; from another device: still pending
    const yes = paths.filter((p) => r.checked.includes(p));
    const no = paths.filter((p) => !r.checked.includes(p));
    if (own) {
      const add = yes.filter((p) => !listHas(me.notOn, p));
      if (add.length) this.setDeviceField(me, 'notOn', [...me.notOn, ...add]);
    } else if (no.length) {
      this.setDeviceField(me, 'notOn', me.notOn.filter((p) => !listHas(no, p)));
    }
    for (const p of yes) if (!listHas(g.notOnConfirmed, p)) g.notOnConfirmed = [...(g.notOnConfirmed || []), p];
    return yes.length > 0 || no.length > 0;
  }

  // New first-level folders of this device: uploaded, or only on this device.
  // 2.1.13: this device's "Only on this device" folders that are no longer here (renamed outside Obsidian, or
  // with the rules back from an older spare copy).
  async missingOnly() {
    const me = this.myDevice();
    if (!me || !me.onlyOn.length) return [];
    const files = await this.listFiles();
    return me.onlyOn.filter((p) => !files.some((f) => VaultLockPlugin.inFolders(f, [p])));
  }

  async askNewFolders(roots) {
    const g = this.settings.github;
    const me = this.myDevice();
    let gone = [];
    try { gone = await this.missingOnly(); } catch (_) { /* ignore */ }
    const r = await this.askScreen({
      icon: '🆕',
      title: 'New folders on this device',
      text: [
        'Ticked folders are uploaded to GitHub and reach your other devices.',
        'Unticked folders stay only on this device: they are never uploaded.',
      ],
      ...(gone.length ? {
        warn: `${gone.map((p) => `"${p}"`).join(', ')} ${gone.length > 1 ? 'were' : 'was'} only on this device and ${gone.length > 1 ? 'are' : 'is'} no longer here. ` +
          'If one of these folders is that one with a new name, leave it unticked: ticked, it would be uploaded.',
      } : {}),
      items: roots.map((p) => ({ key: p, label: p, checked: !gone.length })),
      onText: '☁️ Upload to GitHub',
      offText: '💻 Only on this device',
      buttons: [
        { text: 'Apply', value: 'ok', cta: true },
        { text: 'Ask me later', value: 'later' },
      ],
    });
    if (r.value !== 'superseded') this.endQuestions();
    if (r.value !== 'ok') return false;
    const up = roots.filter((p) => r.checked.includes(p));
    const only = roots.filter((p) => !r.checked.includes(p));
    for (const p of up) if (!listHas(g.allowedNew, p)) g.allowedNew = [...(g.allowedNew || []), p];
    if (only.length) {
      if (me) {
        this.setDeviceField(me, 'onlyOn', [...me.onlyOn, ...only.filter((p) => !listHas(me.onlyOn, p))]);
        for (const p of only) if (!listHas(g.onlyOnDone, p)) g.onlyOnDone = [...(g.onlyOnDone || []), p]; // nothing on GitHub to delete
      } else {
        for (const p of only) if (!listHas(g.excludeFolders, p)) g.excludeFolders = [...(g.excludeFolders || []), p];
      }
    }
    g.heldNew = (g.heldNew || []).filter((p) => !listHas(roots, p));
    this.changeSeq++;
    return true;
  }

  // This device gets a name (and chooses its folders). Returns whether it did.
  async registerDevice(opts = {}) {
    const g = this.settings.github;
    const nm = await this.askDeviceName({ later: !!opts.later, offline: !!opts.offline });
    if (!nm) { this.endQuestions(); return false; }
    if (!g.devices) g.devices = {};
    let id = nm.id;
    if (id && g.devices[id]) {
      if (g.devices[id].removed) this.setDeviceField(g.devices[id], 'removed', false);
    } else {
      id = hex(randomBytes(8));
      g.devices[id] = VaultLockPlugin.newDeviceEntry(nm.name);
    }
    g.deviceId = id;
    this.saveDeviceId(id);
    const me = g.devices[id];
    this.changeSeq++;
    this.log(`this device named "${me.name}" (${id.slice(0, 6)}${nm.id ? ', picked from the list' : ', new'})`);
    this.logIdentity();
    const roots = [...new Map([...(g.remoteFolders || []), ...VaultLockPlugin.rootsOf(Object.keys(g.syncedShas || {}))]
      .map((x) => [x.toLowerCase(), x])).values()].sort((a, b) => a.localeCompare(b));
    if (roots.length) {
      const f = await this.askDeviceFolders({ roots, preset: me.notOn, clone: false });
      this.endQuestions();
      if (f) {
        const added = f.notOn.filter((p) => !listHas(me.notOn, p));
        const removed = me.notOn.filter((p) => !listHas(f.notOn, p));
        if (removed.length) {
          this.setDeviceField(me, 'notOn', me.notOn.filter((p) => !listHas(removed, p)));
          this.setDeviceField(me, 'notOnDone', me.notOnDone.filter((p) => !listHas(removed, p)));
        }
        if (added.length) await this.confirmNotOnHere(added, true); // added only if you confirm
      }
    } else {
      this.endQuestions();
    }
    await this.saveSettings();
    new Notice(`Vault Lock: this device is "${me.name}".`, 8000);
    this.refreshSettingTab();
    return true;
  }

  // "Name this device" button. With GitHub connected, it first reads the devices table (without
  // syncing) so you can pick this device if it was already there; without it, the name stays here
  // and joins the table on the first sync.
  async nameThisDevice() {
    if (this.myDevice()) return;
    const known = this.settings.github.deviceId;
    if (this.asking || this.busy || this.syncing) {
      new Notice('Vault Lock: another operation is running. Try again in a moment.', 6000);
      return;
    }
    const g = this.settings.github;
    const missing = [];
    if (!g.owner.trim() || !g.repo.trim()) missing.push('user and repository');
    if (!this.keys) missing.push('password');
    else if (!this.token) missing.push('token');
    let offline = missing.length > 0 || this.status !== 'unlocked';
    if (!offline) {
      this.asking = true;
      try {
        await this.fetchDevicesTable();
      } catch (e) {
        offline = true;
        missing.push('connection: ' + e.message);
        this.log('devices table not read: ' + e.message);
      } finally {
        this.asking = false;
      }
      if (known && this.myDevice()) {
        // it already had a name: recognized from GitHub's table
        this.logIdentity();
        new Notice(`Vault Lock: this device is "${this.myDevice().name}" (recognized from GitHub).`, 8000);
        this.refreshSettingTab();
        return;
      }
    }
    this.asking = true;
    let ok = false;
    try {
      ok = await this.registerDevice({ later: true, offline });
    } catch (e) {
      console.error('[Vault Lock] naming the device', e);
      new Notice('Vault Lock: could not name this device: ' + e.message, 10000);
    } finally {
      this.asking = false;
    }
    if (!ok) return;
    if (offline) {
      new Notice(`Vault Lock: the name is added to the devices table on GitHub on the first sync (GitHub is not connected yet: missing ${missing.join(', ')}).`, 12000);
      this.refreshSettingTab();
      return;
    }
    await this.askPendingQuestions({ sync: true, skipName: true, force: true });
  }

  // The devices table and the first-level folders on GitHub, read without syncing (nothing is written).
  async fetchDevicesTable() {
    const g = this.settings.github;
    if (g.syncedRepo && g.syncedRepo !== this.repoIdent()) return; // another repository: read on the next sync
    const st = await this.readRemote(this.repoPath(), (g.branch || 'main').trim(), { noCreate: true });
    if (!st.headSha || !st.manifest) return; // empty repository: nothing yet
    g.remoteFolders = VaultLockPlugin.rootsOf([...st.remote.keys()]);
    if (st.rcfg) g.devices = VaultLockPlugin.mergeDevices(g.devices || {}, st.rcfg.devices || {});
  }

  // 2.1.4: Storage usage. What the repository takes on GitHub now (its files as GitHub stores them,
  // encrypted), by first-level folder, plus the copy of Obsidian's settings and Vault Lock's own files,
  // and the whole repository with its history as GitHub reports it (GitHub recalculates that figure from
  // time to time). Only reads: nothing is written to GitHub. Needs the vault key to read the file list
  // (the names on GitHub are hidden). Kept in data.json (github.storage) and shown under Status.
  async measureStorage() {
    if (this._measuring) return this._measuring;
    const run = async () => {
      const g = this.settings.github;
      if (!this.canSync()) throw new Error('Sync with GitHub is not set up on this device.');
      if (!(this.status === 'unlocked' && this.keys)) throw new Error('Unlock the vault to measure.');
      const R = this.repoPath();
      const st = await this.readRemote(R, (g.branch || 'main').trim(), { noCreate: true });
      const folders = new Map();
      const top = { bytes: 0, files: 0 };
      const other = { bytes: st.otherBytes || 0, files: (st.other || []).length };
      const listed = new Set();
      for (const [path, name] of st.names) {
        listed.add(name);
        if (!st.sizes.has(name)) continue; // in the list but missing on GitHub (the sync reports it)
        const b = st.sizes.get(name);
        const i = path.indexOf('/');
        if (i <= 0) { top.bytes += b; top.files++; continue; }
        const r = path.slice(0, i);
        let f = folders.get(r.toLowerCase());
        if (!f) folders.set(r.toLowerCase(), (f = { name: r, bytes: 0, files: 0 }));
        f.bytes += b;
        f.files++;
      }
      // files under f/ that the list does not know (added on GitHub by hand): counted apart
      for (const [name, b] of st.sizes) if (!listed.has(name)) { other.bytes += b; other.files++; }
      const settings = { bytes: (st.settingsSize && st.settingsSize.bytes) || 0, files: (st.settingsSize && st.settingsSize.files) || 0 };
      const list = [...folders.values()].sort((a, b) => b.bytes - a.bytes || a.name.localeCompare(b.name));
      const total = list.reduce((n, f) => n + f.bytes, 0) + top.bytes + settings.bytes + (st.ownBytes || 0) + other.bytes;
      const files = list.reduce((n, f) => n + f.files, 0) + top.files + settings.files + other.files;
      let history = null;
      try {
        const info = await this.ghOk('GET', R);
        if (info && Number.isFinite(info.size) && info.size > 0) history = info.size * 1024; // GitHub gives KB
      } catch (e) { this.log('repository size not read: ' + e.message); }
      // listZip (2.1.5): the file list on GitHub is compressed (format 4)
      const m = { t: new Date().toISOString(), repo: this.repoIdent(), total, files, folders: list, top, settings, own: st.ownBytes || 0, other, history, listZip: !!(st.manifest && st.manifest.zip) };
      g.storage = m;
      // the folders on GitHub, read just now: the devices table shows them too
      const before = (g.remoteFolders || []).join('\n');
      if (st.headSha && st.manifest) {
        g.remoteFolders = VaultLockPlugin.rootsOf([...st.remote.keys()]);
        g.allowedNew = (g.allowedNew || []).filter((r) => !listHas(g.remoteFolders, r));
      }
      // the devices table too (who reads the compressed list, 2.1.5), as "Devices connected to GitHub" does
      if (st.rcfg) g.devices = VaultLockPlugin.mergeDevices(g.devices || {}, st.rcfg.devices || {});
      await this.saveSettings();
      this.log(`storage on GitHub: ${sizeText(total)} in ${files} file(s)${history ? `, repository with history about ${sizeText(history)}` : ''}`);
      return { m, foldersChanged: before !== (g.remoteFolders || []).join('\n') };
    };
    this._measuring = run().finally(() => { this._measuring = null; });
    return this._measuring;
  }

  // 2.1.5: this device's entry in the devices table says which file list format it reads. A device on 2.1.5
  // or later that can decompress says 4; older versions say nothing (0). Returns whether it changed.
  announceListFormat() {
    const g = this.settings.github;
    const me = g.deviceId && (g.devices || {})[g.deviceId];
    if (!me || me.removed || !canInflate() || (Number(me.reads) || 0) >= LIST_FORMAT_ZIP) return false;
    me.reads = LIST_FORMAT_ZIP;
    me.readsT = Math.max(Date.now(), (me.readsT || 0) + 1);
    return true;
  }

  // 2.1.5: the file list is written compressed (format 4) only when this device can compress it and every
  // device in the table has said it reads it; otherwise in format 3, which every version reads. A device still
  // on 2.1.4 or earlier would not read a compressed list: nothing changes until it is updated and syncs.
  listZipOk() {
    if (!canDeflate()) return false;
    const devs = this.activeDevices();
    return devs.length > 0 && devs.every(([, e]) => (Number(e.reads) || 0) >= LIST_FORMAT_ZIP);
  }

  // The devices that keep the list uncompressed (they did not say they read format 4), by name.
  listZipWaiting() {
    return this.activeDevices().filter(([, e]) => (Number(e.reads) || 0) < LIST_FORMAT_ZIP).map(([, e]) => e.name);
  }

  // The last measurement, if it belongs to the repository set up now.
  storageInfo() {
    const m = this.settings.github.storage;
    return m && typeof m === 'object' && m.repo === this.repoIdent() && Array.isArray(m.folders) ? m : null;
  }

  // A new measurement is worth it: none yet, older than the last sync, or older than a day.
  storageStale() {
    const m = this.storageInfo();
    if (!m) return true;
    const t = Date.parse(m.t) || 0;
    const last = Date.parse(this.settings.github.lastSync || '') || 0;
    return t < last || Date.now() - t > 24 * 3600 * 1000;
  }

  // The questions that wait for you: the name of this device, "Not on this device" set from another
  // device, and new folders. Asked when you are there (opening, coming back, syncing by hand), never
  // in the middle of an automatic sync. opts.sync: sync afterwards if something changed.
  async askPendingQuestions(opts = {}) {
    if (this.asking || this.busy || this.syncing || this.status !== 'unlocked' || !this.keys || !this.syncOn() || !this.canSync()) {
      if (opts.force) new Notice('Vault Lock: the other questions (new folders…) will be asked on the next sync.', 8000);
      return false;
    }
    const g = this.settings.github;
    this.asking = true;
    let changed = false;
    try {
      if (!this.myDevice() && !opts.skipName && g.deviceId) {
        // the id is known but its entry is not here yet: GitHub's table brings it back, no question
        try { await this.fetchDevicesTable(); } catch (e) { this.log('devices table not read: ' + e.message); }
        if (this.myDevice()) { this.logIdentity(); changed = true; }
      }
      if (!this.myDevice() && !opts.skipName) changed = (await this.registerDevice({ later: true })) || changed;
      const req = this.notOnRequests();
      if (req.length) changed = (await this.confirmNotOnHere(req, false)) || changed;
      const oo = this.othersOnlyPendingNames();
      if (oo.length) changed = (await this.confirmOthersOnly(oo)) || changed;
      try { if ((await this.followMissedRenames()).length) changed = true; } catch (e) { this.log('renamed folders not checked: ' + e.message); }
      let fresh = [];
      try { fresh = this.newRootsAmong(VaultLockPlugin.rootsOf(await this.listFiles()), g.remoteFolders || []); } catch (_) { /* ignore */ }
      const roots = [...new Map([...(g.heldNew || []), ...fresh].map((x) => [x.toLowerCase(), x])).values()];
      if (roots.length) changed = (await this.askNewFolders(roots)) || changed;
    } finally {
      this.asking = false;
    }
    if (changed) {
      await this.saveSettings();
      this.refreshSettingTab();
      if (opts.sync) await this.syncNowWithNotice({ skipQuestions: true });
    }
    return changed;
  }

  // After changing rules from the settings: sync a moment later (several clicks, one sync).
  scheduleRuleSync() {
    if (this.ruleSyncTimer) clearTimeout(this.ruleSyncTimer);
    this.ruleSyncTimer = setTimeout(() => {
      this.ruleSyncTimer = null;
      if (this.status === 'unlocked' && this.keys && this.syncOn() && this.canSync() && !this.syncing && !this.busy) {
        this.syncNowWithNotice({ skipQuestions: true });
      }
    }, RULE_SYNC_DELAY);
  }

  async syncNowWithNotice(opts = {}) {
    if (!this.syncOn()) {
      new Notice('Vault Lock: sync is off. Turn it on in Settings → Vault Lock → Sync with GitHub.', 10000);
      return;
    }
    const g = this.settings.github;
    if (!g.enabled || !g.owner || !g.repo || (!this.token && !g.tokenEnc)) {
      new Notice('Vault Lock: GitHub is not configured. Fill in user, repository and token in Settings → Vault Lock → GitHub sync.', 10000);
      return;
    }
    if (this.status === 'unlocked' && !this.keys) return this.needPassword();
    if (this.status !== 'unlocked') {
      new Notice('Vault Lock: unlock the vault to sync manually.');
      return;
    }
    // the questions that wait for you, first (the name of this device, new folders…)
    if (!opts.skipQuestions) {
      try { await this.askPendingQuestions({ sync: false }); } catch (e) { console.error('[Vault Lock] questions', e); }
    }
    if (this.syncing) return;
    const n = new Notice('Syncing with GitHub…', 0);
    try {
      const r = await this.syncToGitHub((t) => n.setMessage(t));
      n.setMessage(this.syncSummary(r));
      this.refreshSettingTab();
    } catch (e) {
      if (e.repoGone) n.hide();
      else n.setMessage('Sync error: ' + e.message);
    }
    setTimeout(() => n.hide(), 6000);
  }

  async testGitHub() {
    if (!this.token) throw new Error('The token is missing.');
    const info = await this.ghOk('GET', this.repoPath());
    if (info.permissions && info.permissions.push === false) {
      throw new Error('The token has no write permission on the repository.');
    }
    return `Connected to ${info.full_name}${info.private ? ' (private)' : ' ⚠️ (PUBLIC)'}.`;
  }

  // ------------------------------------------------ Obsidian settings between devices (2.1)
  // A copy of the config folder (.obsidian) in the folder settings/ of the repository: every file is
  // encrypted, padded and named like a note (with the path "/settings/<path inside the config folder>"),
  // and an encrypted file list (settings/index) pins the exact copy of each one. It is uploaded and
  // applied only when you ask; the vault sync leaves the folder alone. Format: SPEC.md, section 8.

  configDir() {
    return this.app.vault.configDir || '.obsidian';
  }

  isMobilePlatform() {
    return Platform && typeof Platform.isMobile === 'boolean' ? Platform.isMobile : !!this.isMobileLike;
  }

  // The layout file of this kind of device: Obsidian keeps one for computers and one for phones and tablets.
  layoutFile() {
    return this.isMobilePlatform() ? 'workspace-mobile.json' : 'workspace.json';
  }

  // Never copied, in either direction: this plugin's folder (its code, and its settings with the token and
  // the sync history, belong to each device) and its startup cover, which each device manages.
  settingsNever(rel) {
    if (String(rel).toLowerCase() === `snippets/${COVER_SNIPPET}.css`) return true;
    const pd = settingsPluginDir(rel);
    if (!pd) return false;
    const own = [(this.manifest && this.manifest.id) || 'vault-lock-crypt'];
    const cd = this.configDir();
    const dir = this.manifest && this.manifest.dir;
    if (dir && dir.startsWith(cd + '/plugins/')) own.push(dir.slice(cd.length + '/plugins/'.length).split('/')[0]);
    return own.some((o) => o.toLowerCase() === pd.toLowerCase());
  }

  // Does this device copy this file (upload it, and apply it when downloading)?
  settingsHandled(rel) {
    const kind = settingsKindOf(rel);
    if (!kind || this.settingsNever(rel)) return false;
    const o = this.settings.settingsSync;
    if (!o.kinds[kind]) return false;
    if (kind === 'layout' && rel !== this.layoutFile()) return false;
    return !VaultLockPlugin.inFolders(rel, o.exclude);
  }

  // Every file of the config folder, as paths inside it.
  async listConfigFiles() {
    const cd = this.configDir();
    const out = [];
    // rel: the folder's path inside the config folder
    const skipDir = (rel) => {
      const segs = rel.split('/');
      const name = segs[segs.length - 1];
      return name === '.git' || name === 'node_modules' || settingsCacheDir(segs);
    };
    if (this.fsx.isNode) {
      const walk = async (rel) => {
        let ents;
        try {
          ents = await fs.promises.readdir(this.fsx.abs(rel ? cd + '/' + rel : cd), { withFileTypes: true });
        } catch (_) {
          return;
        }
        for (const e of ents) {
          const r = rel ? rel + '/' + e.name : e.name;
          if (e.isDirectory()) { if (!skipDir(r)) await walk(r); } else if (e.isFile()) out.push(r);
        }
      };
      await walk('');
    } else {
      const a = this.app.vault.adapter;
      const pre = cd + '/';
      const walk = async (dir) => {
        let l;
        try { l = await a.list(dir); } catch (_) { return; }
        for (const f of l.files || []) {
          const p = f.replace(/^\/+/, '');
          if (p.startsWith(pre)) out.push(p.slice(pre.length));
        }
        for (const d of l.folders || []) {
          const p = d.replace(/^\/+/, '');
          if (p.startsWith(pre) && !skipDir(p.slice(pre.length))) await walk(p);
        }
      };
      await walk(cd);
    }
    return out.filter((r) => r && !r.endsWith(TMP_EXT));
  }

  // A settings file as it is uploaded: appearance.json without this device's startup cover.
  settingsForUpload(rel, plain) {
    if (rel !== 'appearance.json') return plain;
    try {
      const j = JSON.parse(fromUtf8(plain));
      if (j && Array.isArray(j.enabledCssSnippets) && j.enabledCssSnippets.includes(COVER_SNIPPET)) {
        j.enabledCssSnippets = j.enabledCssSnippets.filter((x) => x !== COVER_SNIPPET);
        return utf8(JSON.stringify(j, null, 2));
      }
    } catch (_) { /* uploaded as it is */ }
    return plain;
  }

  async settingsBlob(keys, rel, plain) {
    return ghPad(await encryptBytes(keys, SETTINGS_TAG + rel, plain));
  }

  // A settings file from GitHub: it must be the copy the list pins, authenticate and belong to its path.
  async openSettingsBlob(keys, rel, buf, sha) {
    if ((await gitBlobSha(buf)) !== sha) throw new Error('not the copy the list pins (changed on GitHub)');
    let parsed;
    try { parsed = parseEncrypted(buf); } catch (_) { throw new Error('damaged'); }
    if (keyIdOf(parsed) !== keys.id) throw new Error('encrypted with another key');
    let plain;
    try { plain = await decryptParsed(keys, parsed); } catch (_) { throw new Error('did not pass the security check (modified)'); }
    if (!(await pathTagOk(keys, SETTINGS_TAG + rel, parsed, plain))) throw new Error('belongs to another file');
    return plain;
  }

  // Decrypts and checks the settings file list: it must authenticate with the key and belong to its path,
  // and every entry must be named after its path.
  async openSettingsIndex(keys, buf) {
    let parsed;
    try { parsed = parseEncrypted(buf); } catch (_) { throw securityError('the list of Obsidian settings on GitHub is damaged'); }
    if (keyIdOf(parsed) !== keys.id) {
      const e = new Error(
        'The Obsidian settings on GitHub are encrypted with another password (changed on another device?). ' +
          'Upload them again from a device that has the current password.'
      );
      e.otherKey = true;
      throw e;
    }
    let ix;
    try {
      const plain = await decryptParsed(keys, parsed);
      if (!(await pathTagOk(keys, SETTINGS_INDEX_TAG, parsed, plain))) throw new Error('path');
      ix = parseSettingsIndex(JSON.parse(fromUtf8(plain)));
    } catch (_) {
      throw securityError('the list of Obsidian settings on GitHub did not pass the security check (it was modified)');
    }
    for (const [n, e] of ix.files) {
      if ((await settingsNameOf(keys, e.p)) !== n) throw securityError('the list of Obsidian settings on GitHub is inconsistent');
    }
    return ix;
  }

  // The settings folder in a commit's tree: { tree: name -> sha, indexSha, dirSha }.
  async readSettingsFolder(R, rootTree) {
    const out = { tree: new Map(), indexSha: null, dirSha: null };
    if (!rootTree) return out;
    const root = await this.ghOk('GET', `${R}/git/trees/${rootTree}`);
    const d = (root.tree || []).find((t) => t.path === SETTINGS_DIR && t.type === 'tree');
    if (!d) return out;
    out.dirSha = d.sha;
    const sub = await this.ghOk('GET', `${R}/git/trees/${d.sha}`);
    if (sub.truncated) throw new Error('The settings folder on GitHub is too large to list.');
    for (const t of sub.tree || []) {
      if (t.type !== 'blob') continue;
      const p = SETTINGS_DIR + '/' + t.path;
      if (p === SETTINGS_INDEX) out.indexSha = t.sha;
      else if (SETTINGS_NAME_RE.test(p)) out.tree.set(p, t.sha);
    }
    return out;
  }

  // The copy on GitHub: branch, settings folder and its (decrypted) file list. opts.create: initialize an
  // empty repository; opts.allowStale: a list encrypted with another key is reported (staleKey), not thrown.
  async readSettingsRemote(R, branch, keys, opts = {}) {
    const headSha = opts.create ? await this.ensureBranch(R, branch) : await this.getHead(R, branch);
    const rs = { headSha, baseTree: null, tree: new Map(), indexSha: null, dirSha: null, index: null, staleKey: false };
    if (!headSha) return rs;
    const commit = await this.ghOk('GET', `${R}/git/commits/${headSha}`);
    rs.baseTree = commit.tree.sha;
    Object.assign(rs, await this.readSettingsFolder(R, rs.baseTree));
    if (!rs.indexSha) return rs;
    try {
      rs.index = await this.openSettingsIndex(keys, await this.downloadBlob(R, rs.indexSha));
    } catch (e) {
      if (!(e.otherKey && opts.allowStale)) throw e;
      rs.staleKey = true;
    }
    return rs;
  }

  // Settings operations take the sync's turn: never at the same time as a sync with GitHub.
  async withSyncLock(fn) {
    for (let i = 0; this.syncing && i < 600; i++) await sleep(100);
    if (this.syncing) throw new Error('A sync with GitHub is still running. Try again when it finishes.');
    this.syncing = true;
    try {
      return await fn();
    } finally {
      this.syncing = false;
    }
  }

  // Can the settings be uploaded or downloaded now? Says why not.
  settingsReady() {
    const g = this.settings.github;
    if (!this.syncOn() || !(g.owner || '').trim() || !(g.repo || '').trim()) {
      new Notice('Vault Lock: Obsidian\'s settings travel through your GitHub repository. Turn on and set up "Sync with GitHub" first.', 10000);
      return false;
    }
    if (this.status === 'unlocked' && !this.keys) { this.needPassword(); return false; }
    if (this.status !== 'unlocked' || !this.keys) { new Notice('Vault Lock: unlock the vault first.'); return false; }
    if (!this.canSync()) {
      new Notice('Vault Lock: the GitHub token is missing. Enter it in Settings → Vault Lock → Sync with GitHub.', 10000);
      return false;
    }
    if (!SETTINGS_KINDS.some((k) => this.settings.settingsSync.kinds[k])) {
      new Notice('Vault Lock: nothing is selected to copy (Settings → Vault Lock → Obsidian settings between devices).', 10000);
      return false;
    }
    return true;
  }

  // Upload, step 1: reads the copy on GitHub and this device's settings, and compares them.
  async prepareSettingsUpload(keys, say) {
    const g = this.settings.github;
    const R = this.repoPath();
    const branch = (g.branch || 'main').trim();
    say('connecting to GitHub…');
    await this.checkRepoVisibility(R);
    await nameKeyOf(keys); // derived now, while the key is surely in memory
    const rs = await this.readSettingsRemote(R, branch, keys, { create: true, allowStale: true });
    say('reading this device\'s settings…');
    const cd = this.configDir();
    let rels = (await this.listConfigFiles()).filter((r) => safeSettingsPath(r) && this.settingsHandled(r));
    const local = new Map(); // name on GitHub -> { p, s, n, data }
    const skipped = [];
    // A plugin folder with too many files (data it keeps for itself, not settings): only its own files go,
    // not its subfolders.
    const perPlugin = new Map();
    for (const r of rels) {
      const d = settingsPluginDir(r);
      if (d) perPlugin.set(d, (perPlugin.get(d) || 0) + 1);
    }
    const crowded = new Set([...perPlugin].filter(([, c]) => c > SETTINGS_MAX_PLUGIN_FILES).map(([d]) => d));
    if (crowded.size) {
      rels = rels.filter((r) => {
        const d = settingsPluginDir(r);
        if (!d || !crowded.has(d)) return true;
        return r.split('/').length === 3; // plugins/<folder>/<file>
      });
      for (const d of crowded) skipped.push(`plugins/${d}: only its own files (${perPlugin.get(d)} files with its subfolders, more than ${SETTINGS_MAX_PLUGIN_FILES})`);
    }
    if (rels.length > SETTINGS_MAX_FILES) {
      throw new Error(
        `${rels.length} files to upload, more than ${SETTINGS_MAX_FILES}: that is not settings any more. ` +
          'Leave out the folders that hold data (Settings → Vault Lock → Obsidian settings between devices → Leave out). Nothing was uploaded.'
      );
    }
    await runPool(rels, IO_PARALLEL, async (rel) => {
      try {
        const st = await this.fsx.stat(cd + '/' + rel);
        if (st && st.size > SETTINGS_MAX_FILE) {
          skipped.push(`${rel} (larger than ${SETTINGS_MAX_FILE / 1048576} MB)`);
          return;
        }
        const plain = this.settingsForUpload(rel, await this.fsx.read(cd + '/' + rel));
        const data = await this.settingsBlob(keys, rel, plain);
        local.set(await settingsNameOf(keys, rel), { p: rel, s: await gitBlobSha(data), n: plain.length, data });
      } catch (e) {
        skipped.push(`${rel} (${e.message})`);
      }
    });
    // What this device does not copy (parts not selected here, paths left out) stays on GitHub as it is.
    const files = new Map();
    if (rs.index) {
      for (const [n, e] of rs.index.files) {
        // only real settings files (never a cache left there by 2.1.0, nor a crowded plugin folder's subfolders)
        const pd = settingsPluginDir(e.p);
        const crowdedSub = pd && crowded.has(pd) && e.p.split('/').length > 3;
        if (settingsKindOf(e.p) && !crowdedSub && !this.settingsHandled(e.p) && !this.settingsNever(e.p) && rs.tree.get(n) === e.s) {
          files.set(n, { p: e.p, s: e.s, n: e.n });
        }
      }
    }
    for (const [n, x] of local) files.set(n, { p: x.p, s: x.s, n: x.n });
    const prev = rs.index ? rs.index.files : new Map();
    const changed = [];
    for (const [n, x] of local) {
      const e = prev.get(n);
      if (e && e.s === x.s && rs.tree.get(n) === x.s) x.data = null; // GitHub already has exactly this copy
      else changed.push(x.p);
    }
    const removed = [...prev].filter(([n]) => !files.has(n)).map(([, e]) => e.p);
    const same = !!rs.index && !rs.staleKey && !changed.length && !removed.length;
    return { R, branch, rs, local, files, changed, removed, skipped, same };
  }

  // Upload, step 2: the new settings folder (built apart, then put in place in one commit).
  async commitSettingsUpload(plan, keys, say) {
    const g = this.settings.github;
    const ss = this.settings.settingsSync;
    const { R, rs } = plan;
    const me = this.myDevice();
    const seq = Math.max(rs.index ? rs.index.seq : 0, ss.seq || 0) + 1;
    const ix = {
      seq,
      t: Date.now(),
      dev: g.deviceId || null,
      name: (me && me.name) || this.defaultDeviceName() || '',
      plat: this.isMobilePlatform() ? 'mobile' : 'desktop',
      files: plan.files,
    };
    const ixData = ghPad(await encryptBytes(keys, SETTINGS_INDEX_TAG, utf8(settingsIndexText(ix))));
    const ixSha = await gitBlobSha(ixData);
    const list = [];
    for (const [n, e] of plan.files) {
      const x = plan.local.get(n);
      list.push(x && x.data ? { name: n, sha: x.s, data: x.data } : { name: n, sha: e.s });
    }
    list.push({ name: SETTINGS_INDEX, sha: ixSha, data: ixData });
    const sub = await this.buildSettingsTree(R, list, say);
    say('creating commit…');
    await this.commitSettingsFolder(R, plan.branch, sub, rs.indexSha);
    ss.seenSha = ixSha;
    ss.notified = ixSha;
    ss.seq = seq;
    ss.lastUp = new Date().toISOString();
    await this.saveSettings();
    this.log(`Obsidian settings uploaded: ${plan.files.size} file(s), ${plan.changed.length} new or changed, ${plan.removed.length} removed (version ${seq})`);
    return { files: plan.files.size, changed: plan.changed.length, removed: plan.removed.length };
  }

  // Builds the settings folder on GitHub as a tree of its own: files GitHub already has are referenced
  // by their sha, the others are sent (in batches; the large ones as blobs). Checks what GitHub stored.
  async buildSettingsTree(R, list, say) {
    let cur = null;
    let batch = [];
    let size = 0;
    const flush = async () => {
      if (!batch.length) return;
      const r = await this.ghOk('POST', `${R}/git/trees`, cur ? { base_tree: cur, tree: batch } : { tree: batch });
      cur = r.sha;
      batch = [];
      size = 0;
    };
    const total = list.filter((f) => f.data).length;
    let done = 0;
    for (const f of list) {
      const path = f.name.slice(SETTINGS_DIR.length + 1);
      let entry;
      if (!f.data) {
        entry = { path, mode: '100644', type: 'blob', sha: f.sha };
      } else {
        done++;
        if (say) say(`uploading ${done}/${total}…`, done, total);
        if (f.data.length > INLINE_MAX) {
          const b = await this.ghOk('POST', `${R}/git/blobs`, { content: toB64(f.data), encoding: 'base64' });
          entry = { path, mode: '100644', type: 'blob', sha: b.sha };
        } else {
          entry = { path, mode: '100644', type: 'blob', content: fromUtf8(f.data) }; // encrypted: plain ASCII
          size += f.data.length;
        }
      }
      batch.push(entry);
      if (size >= BATCH_BYTES || batch.length >= BATCH_ENTRIES) await flush();
    }
    await flush();
    const got = await this.ghOk('GET', `${R}/git/trees/${cur}`);
    const m = new Map((got.tree || []).filter((t) => t.type === 'blob').map((t) => [SETTINGS_DIR + '/' + t.path, t.sha]));
    if (m.size !== list.length || list.some((f) => m.get(f.name) !== f.sha)) {
      throw new Error('GitHub stored the settings differently than expected. Nothing was changed: try again.');
    }
    return cur;
  }

  // Puts the settings folder in place on top of the branch head, as long as the settings there are still the
  // ones read before (expectIndexSha). Notes synced meanwhile by another device are kept: it retries.
  async commitSettingsFolder(R, branch, subSha, expectIndexSha) {
    const bp = branch.split('/').map(encodeURIComponent).join('/');
    for (let attempt = 0; ; attempt++) {
      const head = await this.ensureBranch(R, branch);
      const commit = await this.ghOk('GET', `${R}/git/commits/${head}`);
      const now = await this.readSettingsFolder(R, commit.tree.sha);
      if ((now.indexSha || null) !== (expectIndexSha || null)) {
        throw new Error('The settings on GitHub changed in the meantime (uploaded from another device?). Nothing was uploaded: try again.');
      }
      const t = await this.ghOk('POST', `${R}/git/trees`, {
        base_tree: commit.tree.sha,
        tree: [{ path: SETTINGS_DIR, mode: '040000', type: 'tree', sha: subSha }],
      });
      const nc = await this.ghOk('POST', `${R}/git/commits`, { message: this.commitMessage(), tree: t.sha, parents: [head] });
      const r = await this.gh('PATCH', `${R}/git/refs/heads/${bp}`, { sha: nc.sha, force: false });
      if (r.status >= 200 && r.status < 300) return nc.sha;
      if (attempt >= 2) throw new Error('Another device pushed changes at the same time. Nothing was uploaded: try again.');
      await sleep(1500 * (attempt + 1));
    }
  }

  // Download, step 1: reads the copy on GitHub and compares it with this device (nothing is written).
  async prepareSettingsDownload(keys, say) {
    const g = this.settings.github;
    const R = this.repoPath();
    const branch = (g.branch || 'main').trim();
    say('connecting to GitHub…');
    await this.checkRepoVisibility(R);
    await nameKeyOf(keys);
    const rs = await this.readSettingsRemote(R, branch, keys);
    if (!rs.index) return { none: true, rs };
    say('comparing with this device…');
    const cd = this.configDir();
    const win = this.fsx.isNode && typeof process !== 'undefined' && process.platform === 'win32';
    const copyFiles = new Set();
    const copyDirs = new Set();
    for (const e of rs.index.files.values()) {
      copyFiles.add(e.p);
      const d = settingsPluginDir(e.p);
      if (d) copyDirs.add(d);
    }
    const ctx = { copyFiles, copyDirs, skip: new Set(), plat: rs.index.plat };
    const items = [];
    const problems = [];
    let unchanged = 0;
    await runPool([...rs.index.files], IO_PARALLEL, async ([n, e]) => {
      if (!this.settingsHandled(e.p)) return;
      if (rs.tree.get(n) !== e.s) {
        problems.push([e.p, rs.tree.has(n) ? 'replaced on GitHub' : 'missing on GitHub']);
        return;
      }
      if (win && e.p.split('/').some((x) => /[<>"|?*]/.test(x) || /[. ]$/.test(x) || /^(con|prn|aux|nul|com[0-9]|lpt[0-9])(\..*)?$/i.test(x))) {
        problems.push([e.p, 'name not valid on Windows']);
        return;
      }
      try {
        const lp = cd + '/' + e.p;
        const local = (await this.fsx.exists(lp)) ? await this.fsx.read(lp) : null;
        if (SETTINGS_MERGED.has(e.p)) {
          const plain = await this.openSettingsBlob(keys, e.p, await this.downloadBlob(R, e.s), e.s);
          if (this.mergeSettingsFile(e.p, plain, local, ctx).same) { unchanged++; return; }
          items.push({ rel: e.p, name: n, sha: e.s, size: e.n, state: local ? 'changed' : 'new', plain });
          return;
        }
        if (local && (await gitBlobSha(await this.settingsBlob(keys, e.p, local))) === e.s) { unchanged++; return; }
        items.push({ rel: e.p, name: n, sha: e.s, size: e.n, state: local ? 'changed' : 'new' });
      } catch (err) {
        problems.push([e.p, err.message]);
      }
    });
    items.sort((a, b) => a.rel.localeCompare(b.rel));
    problems.sort((a, b) => a[0].localeCompare(b[0]));
    // the plugins that change: name and version from the copy's manifest (small; kept for applying)
    const pluginInfo = {};
    await runPool(items.filter((it) => /^plugins\/[^/]+\/manifest\.json$/.test(it.rel)), 4, async (it) => {
      try {
        it.plain = await this.openSettingsBlob(keys, it.rel, await this.downloadBlob(R, it.sha), it.sha);
        const m = JSON.parse(fromUtf8(it.plain));
        let was = null;
        try { if (await this.fsx.exists(cd + '/' + it.rel)) was = JSON.parse(fromUtf8(await this.fsx.read(cd + '/' + it.rel))).version || null; } catch (_) { was = null; }
        pluginInfo[settingsPluginDir(it.rel)] = {
          name: m && typeof m.name === 'string' ? m.name.slice(0, 100) : null,
          version: m && typeof m.version === 'string' ? m.version.slice(0, 30) : null,
          was: typeof was === 'string' ? was.slice(0, 30) : null,
        };
      } catch (_) { /* shown by its folder name; checked again when applying */ }
    });
    const ss = this.settings.settingsSync;
    return { R, rs, items, problems, unchanged, ctx, pluginInfo, older: rs.index.seq < (ss.seq || 0) };
  }

  // A few files are merged with this device's own instead of replacing them. Returns { data, same }
  // (same: this device already has that content).
  mergeSettingsFile(rel, plain, local, ctx) {
    let r;
    try { r = JSON.parse(fromUtf8(plain)); } catch (_) { return { data: plain, same: !!local && bytesEqual(plain, local) }; }
    let l = null;
    try { l = local ? JSON.parse(fromUtf8(local)) : null; } catch (_) { l = null; }
    let out = r;
    if (rel === 'community-plugins.json') out = this.mergeEnabledPlugins(r, l, ctx);
    else if (rel === 'appearance.json') out = this.mergeAppearance(r, l, ctx);
    else if (rel === 'app.json') out = this.mergeAppJson(r, l, ctx);
    return { data: utf8(JSON.stringify(out, null, 2)), same: l !== null && settingsCanon(out) === settingsCanon(l) };
  }

  // Turned-on community plugins: what the copy says for the plugins it carries and this device applies;
  // this device's own choice for the rest (plugins the copy does not have, left out here or not chosen in
  // the preview). Vault Lock always stays on.
  mergeEnabledPlugins(r, l, ctx) {
    if (!Array.isArray(r)) return r;
    const own = (this.manifest && this.manifest.id) || 'vault-lock-crypt';
    const fromCopy = (id) => id !== own && ctx.copyDirs.has(id) && !ctx.skip.has(id) && this.settingsHandled(`plugins/${id}/manifest.json`);
    const out = [];
    for (const id of r) if (typeof id === 'string' && fromCopy(id) && !out.includes(id)) out.push(id);
    for (const id of Array.isArray(l) ? l : []) if (typeof id === 'string' && !fromCopy(id) && !out.includes(id)) out.push(id);
    if (!out.includes(own)) out.push(own);
    return out;
  }

  // Appearance: the copy's options; the snippets this device does not take from the copy (the copy does not
  // have them, they are left out here, and Vault Lock's startup cover) keep their state here.
  mergeAppearance(r, l, ctx) {
    if (!r || typeof r !== 'object' || Array.isArray(r)) return r;
    const out = Object.assign({}, r);
    const rs = Array.isArray(r.enabledCssSnippets) ? r.enabledCssSnippets : [];
    const ls = l && Array.isArray(l.enabledCssSnippets) ? l.enabledCssSnippets : [];
    const fromCopy = (x) => typeof x === 'string' && x !== COVER_SNIPPET && ctx.copyFiles.has(`snippets/${x}.css`) && this.settingsHandled(`snippets/${x}.css`);
    const list = [];
    for (const x of rs) if (fromCopy(x) && !list.includes(x)) list.push(x);
    for (const x of ls) if (typeof x === 'string' && !fromCopy(x) && !list.includes(x)) list.push(x);
    if (list.length || Array.isArray(r.enabledCssSnippets) || (l && Array.isArray(l.enabledCssSnippets))) out.enabledCssSnippets = list;
    return out;
  }

  // General options: the copy's, except the phone and tablet ones (toolbar, pull-down action…). Those only
  // come from a copy uploaded by a phone or tablet to a phone or tablet; otherwise this device keeps its own.
  mergeAppJson(r, l, ctx) {
    if (!r || typeof r !== 'object' || Array.isArray(r)) return r;
    if (ctx.plat === 'mobile' && this.isMobilePlatform()) return r;
    const phone = (k) => /^mobile/.test(k);
    const out = {};
    for (const k of Object.keys(r)) if (!phone(k)) out[k] = r[k];
    if (l && typeof l === 'object' && !Array.isArray(l)) for (const k of Object.keys(l)) if (phone(k)) out[k] = l[k];
    return out;
  }

  // Download, step 2: downloads what you chose, checks every file (nothing is written if one fails),
  // turns off the plugins that change and writes the files. Nothing is deleted on this device.
  async applySettingsDownload(plan, chosen, keys, say) {
    if (this.busy) throw new Error('Another operation is running. Try again in a moment.');
    const cd = this.configDir();
    const items = plan.items.filter((it) => chosen.has(it.rel));
    const skip = new Set(); // plugins not chosen: they keep this device's choice in the list of turned-on plugins
    for (const it of plan.items) {
      const d = settingsPluginDir(it.rel);
      if (d && !chosen.has(it.rel)) skip.add(d);
    }
    const ctx = { copyFiles: plan.ctx.copyFiles, copyDirs: plan.ctx.copyDirs, skip, plat: plan.ctx.plat };
    const out = new Map();
    const failed = [];
    let dn = 0;
    await runPool(items, 4, async (it) => {
      try {
        const plain = it.plain || (await this.openSettingsBlob(keys, it.rel, await this.downloadBlob(plan.R, it.sha), it.sha));
        out.set(it.rel, plain);
      } catch (e) {
        failed.push(`${it.rel}: ${e.message}`);
      }
      dn++;
      say(`downloading ${dn}/${items.length}…`, dn, items.length);
    });
    if (failed.length) {
      throw new Error(`${failed.length} file(s) did not pass the security check, so nothing was applied: ${shortList(failed)}`);
    }
    for (const rel of [...out.keys()]) {
      if (!SETTINGS_MERGED.has(rel)) continue;
      let local = null;
      try { if (await this.fsx.exists(cd + '/' + rel)) local = await this.fsx.read(cd + '/' + rel); } catch (_) { local = null; }
      out.set(rel, this.mergeSettingsFile(rel, out.get(rel), local, ctx).data);
    }
    if (this.keys !== keys || this.status !== 'unlocked') throw new Error('The vault was locked in the meantime. Nothing was applied.');
    // Plugins whose files change are turned off first, so they cannot save their old settings over the new ones.
    const pl = this.app.plugins;
    const idOfDir = new Map();
    try {
      for (const m of Object.values((pl && pl.manifests) || {})) {
        if (m && m.id && typeof m.dir === 'string' && m.dir.startsWith(cd + '/plugins/')) idOfDir.set(m.dir.slice(cd.length + '/plugins/'.length).split('/')[0], m.id);
      }
    } catch (_) { /* by folder name */ }
    const dirs = new Set([...out.keys()].map(settingsPluginDir).filter(Boolean));
    for (const d of dirs) {
      const id = idOfDir.get(d) || d;
      try {
        if (pl && pl.plugins && pl.plugins[id] && typeof pl.disablePlugin === 'function') await pl.disablePlugin(id);
      } catch (e) {
        this.log(`settings: could not turn off the plugin ${id} before updating it: ${e.message}`);
      }
    }
    say('writing…');
    const notWritten = [];
    this.busy = true; // no inactivity lock while the files are written
    try {
      for (const [rel, data] of out) {
        try { await this.fsx.write(cd + '/' + rel, data); } catch (e) { notWritten.push(`${rel}: ${e.message}`); }
      }
    } finally {
      this.busy = false;
    }
    // The tab layout: also loaded now, so the layout Obsidian saves before reloading is already the new one.
    const lf = this.layoutFile();
    if (out.has(lf) && !notWritten.some((x) => x.startsWith(lf + ':'))) {
      try {
        const lay = JSON.parse(fromUtf8(out.get(lf)));
        this.settings.savedLayout = null;
        if (lay && typeof lay === 'object' && typeof this.app.workspace.changeLayout === 'function') await this.app.workspace.changeLayout(lay);
      } catch (e) {
        this.log('settings: the tab layout will load after reloading: ' + e.message);
      }
    }
    const ss = this.settings.settingsSync;
    ss.seenSha = plan.rs.indexSha;
    ss.notified = plan.rs.indexSha;
    ss.seq = Math.max(ss.seq || 0, plan.rs.index.seq);
    ss.lastDown = new Date().toISOString();
    await this.saveSettings();
    this.log(
      `Obsidian settings applied: ${out.size - notWritten.length} file(s) from "${plan.rs.index.name || '?'}" (version ${plan.rs.index.seq})` +
        (notWritten.length ? `; NOT written: ${notWritten.join(', ')}` : '')
    );
    return { written: out.size - notWritten.length, notWritten, plugins: dirs.size };
  }

  // "Upload settings" (button and command).
  async uploadSettingsWithNotice() {
    if (!this.settingsReady()) return;
    const ss = this.settings.settingsSync;
    const keys = this.keys;
    let n = new Notice('Obsidian settings: connecting to GitHub…', 0);
    const say = (t) => n.setMessage('Obsidian settings: ' + t);
    try {
      const plan = await this.withSyncLock(() => this.prepareSettingsUpload(keys, say));
      const skippedText = plan.skipped.length ? ` Not copied: ${shortList(plan.skipped, 3)}.` : '';
      if (plan.same) {
        ss.seenSha = plan.rs.indexSha;
        ss.notified = plan.rs.indexSha;
        await this.saveSettings();
        n.setMessage('Obsidian settings: GitHub already has exactly these settings. Nothing to upload.' + skippedText);
        setTimeout(() => n.hide(), 8000);
        return;
      }
      const ix = plan.rs.index;
      const unseen = ix && plan.rs.indexSha !== ss.seenSha && (!ix.dev || ix.dev !== this.settings.github.deviceId);
      if (unseen || plan.rs.staleKey) {
        n.hide();
        const what = `${plan.changed.length} file(s) new or changed, ${plan.removed.length} removed`;
        const ok = await this.confirmAsync(
          'Replace the settings on GitHub?',
          plan.rs.staleKey
            ? `The Obsidian settings on GitHub are encrypted with an earlier password and can no longer be read. Uploading replaces them with this device's settings (${what}).`
            : `GitHub has Obsidian settings uploaded from ${ix.name ? '"' + ix.name + '"' : 'another device'} on ${VaultLockPlugin.when(ix.t)} that this device has not applied. ` +
                `Uploading replaces them with this device's settings (${what}). To bring that device's settings here instead, use "Download settings".`,
          'Upload and replace',
          'Cancel'
        );
        if (!ok) return;
        n = new Notice('Obsidian settings: uploading…', 0);
      }
      const r = await this.withSyncLock(() => this.commitSettingsUpload(plan, keys, say));
      n.setMessage(`Obsidian settings uploaded to GitHub: ${r.changed} file(s) new or changed, ${r.removed} removed (${r.files} in the copy).` + skippedText);
      this.refreshSettingTab();
    } catch (e) {
      if (e.repoGone) { n.hide(); await this.onRepoGone(e.message); return; }
      n.setMessage('Obsidian settings: ' + e.message);
    }
    setTimeout(() => n.hide(), 10000);
  }

  // "Download settings" (button, command and the link of the new-settings message): shows what would change.
  async downloadSettingsWithPreview() {
    if (!this.settingsReady()) return;
    const ss = this.settings.settingsSync;
    const keys = this.keys;
    const n = new Notice('Obsidian settings: connecting to GitHub…', 0);
    const say = (t) => n.setMessage('Obsidian settings: ' + t);
    let plan;
    try {
      plan = await this.withSyncLock(() => this.prepareSettingsDownload(keys, say));
    } catch (e) {
      if (e.repoGone) { n.hide(); await this.onRepoGone(e.message); return; }
      n.setMessage('Obsidian settings: ' + e.message);
      setTimeout(() => n.hide(), 12000);
      return;
    }
    if (plan.none) {
      n.setMessage('Obsidian settings: there is no copy on GitHub yet. Upload one from the device whose settings you want ("Upload settings").');
      setTimeout(() => n.hide(), 10000);
      return;
    }
    const ix = plan.rs.index;
    if (!plan.items.length && !plan.problems.length) {
      ss.seenSha = plan.rs.indexSha;
      ss.notified = plan.rs.indexSha;
      ss.seq = Math.max(ss.seq || 0, ix.seq);
      await this.saveSettings();
      n.setMessage(`Obsidian settings: this device already has the settings on GitHub (uploaded from ${ix.name ? '"' + ix.name + '"' : 'a device'} on ${VaultLockPlugin.when(ix.t)}).`);
      setTimeout(() => n.hide(), 8000);
      return;
    }
    n.hide();
    new SettingsPreviewModal(this.app, this, plan, (chosen, ui) => this.applySettingsChosen(plan, chosen, keys, ui)).open();
  }

  async applySettingsChosen(plan, chosen, keys, ui) {
    try {
      if (this.keys !== keys || this.status !== 'unlocked') throw new Error('The vault was locked in the meantime. Nothing was applied.');
      const r = await this.withSyncLock(() => this.applySettingsDownload(plan, chosen, keys, (t) => ui.progress(t)));
      ui.finished(r);
      if (!r.notWritten.length) setTimeout(() => this.reloadObsidian(), 2000);
    } catch (e) {
      ui.failed(e.message);
    }
  }

  // After a sync: GitHub has settings (another device uploaded them) that this device has not applied.
  checkSettingsNews(sha) {
    try {
      const ss = this.settings.settingsSync;
      if (!sha || !ss.notify || sha === ss.seenSha || sha === ss.notified) return;
      ss.notified = sha;
      this.saveSettings();
      const text = 'Vault Lock: GitHub has Obsidian settings (plugins, themes, options…) that this device has not applied. ';
      let msg = text + 'To see them: Settings → Vault Lock → Obsidian settings between devices → Download.';
      if (typeof createFragment === 'function') {
        msg = createFragment((f) => {
          f.appendText(text);
          const a = f.createEl('a', { text: 'See what would change', href: '#' });
          a.addEventListener('click', (ev) => { ev.preventDefault(); this.downloadSettingsWithPreview(); });
        });
      }
      new Notice(msg, 20000);
    } catch (_) { /* ignore */ }
  }

  // Password changed: the settings copy, re-encrypted with the new key. Returns the tree entry of the new
  // settings folder (or null if there is none).
  async rekeySettings(R, rootTree, oldK, newK) {
    const sf = await this.readSettingsFolder(R, rootTree);
    if (!sf.indexSha) return null;
    const ix = await this.openSettingsIndex(oldK, await this.downloadBlob(R, sf.indexSha));
    const files = new Map();
    const list = [];
    for (const [n, e] of ix.files) {
      if (sf.tree.get(n) !== e.s) continue; // not on GitHub as the list says: left out
      const plain = await this.openSettingsBlob(oldK, e.p, await this.downloadBlob(R, e.s), e.s);
      const data = await this.settingsBlob(newK, e.p, plain);
      const nn = await settingsNameOf(newK, e.p);
      const s = await gitBlobSha(data);
      files.set(nn, { p: e.p, s, n: e.n });
      list.push({ name: nn, sha: s, data });
    }
    const seq = ix.seq + 1;
    const ixData = ghPad(await encryptBytes(newK, SETTINGS_INDEX_TAG, utf8(settingsIndexText({ ...ix, seq, files }))));
    const ixSha = await gitBlobSha(ixData);
    list.push({ name: SETTINGS_INDEX, sha: ixSha, data: ixData });
    const sub = await this.buildSettingsTree(R, list);
    const ss = this.settings.settingsSync;
    if (ss.seenSha === sf.indexSha) ss.seenSha = ixSha;
    if (ss.notified === sf.indexSha) ss.notified = ixSha;
    ss.seq = Math.max(ss.seq || 0, seq);
    this.log(`password changed: the copy of Obsidian's settings on GitHub was re-encrypted (${files.size} file(s))`);
    return { path: SETTINGS_DIR, mode: '040000', type: 'tree', sha: sub };
  }

  confirmAsync(title, text, okText, cancelText) {
    return new Promise((resolve) => {
      let ok = false;
      const m = new ConfirmModal(this.app, title, text, () => { ok = true; resolve(true); }, okText, cancelText);
      const close = m.onClose.bind(m);
      m.onClose = () => { close(); setTimeout(() => { if (!ok) resolve(false); }, 0); };
      m.open();
    });
  }

  reloadObsidian() {
    try {
      const c = this.app.commands;
      if (c && typeof c.executeCommandById === 'function' && c.executeCommandById('app:reload')) return;
    } catch (_) { /* below */ }
    try { window.location.reload(); } catch (_) { /* ignore */ }
  }

  // 2.1.4: "Open another vault" on the lock screen (desktop). Obsidian's vault manager opens in a window of its
  // own, as with "Manage vaults": the vault you pick opens in a new window. This vault stays as it is, locked
  // under the lock screen, until you close its window ("Close Obsidian") or unlock it.
  openVaultManager() {
    this.log('lock screen: "Open another vault"');
    if (obsidianAtLeast('1.11.7')) {
      try {
        window.open('obsidian://choose-vault'); // Obsidian URI: opens the vault manager
        return;
      } catch (e) { console.error('[Vault Lock] obsidian://choose-vault', e); }
    }
    try {
      const c = this.app.commands;
      if (c && typeof c.executeCommandById === 'function' && c.executeCommandById('app:open-vault')) return;
    } catch (e) { console.error('[Vault Lock] app:open-vault', e); }
    new Notice('Vault Lock: Obsidian did not open its list of vaults. Click "Close Obsidian" and open the other vault from Obsidian\'s start screen.', 12000);
  }

  static when(t) {
    try { return new Date(t).toLocaleString([], { dateStyle: 'medium', timeStyle: 'short' }); } catch (_) { return '?'; }
  }
}

// ---------------------------------------------------------------------------
// Modal windows
// ---------------------------------------------------------------------------
class ChangePasswordModal extends Modal {
  constructor(app, plugin) {
    super(app);
    this.plugin = plugin;
  }

  onOpen() {
    const { contentEl } = this;
    contentEl.addClass('vault-lock-modal');
    contentEl.createEl('h3', { text: 'Change password' });
    const cur = contentEl.createEl('input', { attr: { type: 'password', placeholder: 'Current password' } });
    const nw = contentEl.createEl('input', { attr: { type: 'password', placeholder: 'New password' } });
    const cf = contentEl.createEl('input', { attr: { type: 'password', placeholder: 'Repeat the new password' } });
    contentEl.createEl('p', {
      cls: 'vault-lock-info',
      text: 'With sync on, the copy on GitHub is re-encrypted with the new password at the same time (GitHub must be reachable). On your other devices, use "Reconnect to GitHub" with the new password.',
    });
    const err = contentEl.createEl('p', { cls: 'vault-lock-error' });
    const btn = contentEl.createEl('button', { cls: 'mod-cta', text: 'Change' });
    btn.addEventListener('click', async () => {
      btn.disabled = true;
      err.setText('Working…');
      const e = await this.plugin.changePassword(cur.value, nw.value, cf.value);
      btn.disabled = false;
      if (e) err.setText(e);
      else { new Notice('Password changed.'); this.close(); }
    });
  }

  onClose() {
    this.contentEl.empty();
  }
}

// Asks the password and runs o.run(pw) (null = done, text = error shown in the window).
class PasswordModal extends Modal {
  constructor(app, o) {
    super(app);
    this.o = o;
  }

  onOpen() {
    const { contentEl } = this;
    contentEl.addClass('vault-lock-modal');
    contentEl.createEl('h3', { text: this.o.title });
    contentEl.createEl('p', { cls: 'vault-lock-info', text: this.o.text });
    const pw = contentEl.createEl('input', { attr: { type: 'password', placeholder: 'Password', autocomplete: 'current-password' } });
    const err = contentEl.createEl('p', { cls: 'vault-lock-error' });
    const btn = contentEl.createEl('button', { cls: 'mod-cta', text: this.o.button || 'OK' });
    const go = async () => {
      if (btn.disabled) return;
      btn.disabled = true;
      err.setText('Working…');
      let e = null;
      try { e = await this.o.run(pw.value); } catch (x) { e = 'Error: ' + x.message; }
      btn.disabled = false;
      if (e) {
        err.setText(e);
        return;
      }
      this.ok = true;
      this.close();
      if (this.o.done) this.o.done();
    };
    btn.addEventListener('click', go);
    pw.addEventListener('keydown', (ev) => { if (ev.key === 'Enter') go(); });
    setTimeout(() => pw.focus(), 50);
  }

  onClose() {
    this.contentEl.empty();
    if (!this.ok && this.o.cancel) this.o.cancel();
  }
}

class ResetGitHubModal extends Modal {
  constructor(app, plugin, onDone) {
    super(app);
    this.plugin = plugin;
    this.onDone = onDone;
  }

  onOpen() {
    const { contentEl } = this;
    contentEl.createEl('h3', { text: 'Type your password' });
    contentEl.createEl('p', { text: 'To confirm that you want to delete the GitHub repository and the plugin settings, type your Vault Lock password.' });
    const input = contentEl.createEl('input', { type: 'password', cls: 'vault-lock-input', attr: { placeholder: 'Password' } });
    const btns = contentEl.createDiv({ cls: 'vault-lock-buttons' });
    const yes = btns.createEl('button', { cls: 'mod-warning', text: 'Yes, delete everything' });
    const no = btns.createEl('button', { text: 'No' });
    const go = () => { if (input.value) this.run(input.value); };
    yes.addEventListener('click', go);
    no.addEventListener('click', () => this.close());
    input.addEventListener('keydown', (e) => { if (e.key === 'Enter') go(); });
    setTimeout(() => input.focus(), 50);
  }

  async run(pw) {
    const { contentEl } = this;
    contentEl.empty();
    contentEl.createEl('h3', { text: 'Deleting the repository and the settings…' });
    const names = [
      'Check the password',
      'Check the repository on GitHub',
      'Decrypt the notes encrypted on this device',
      'Delete the repository on GitHub (content and history)',
      'Delete the plugin internal files in this vault',
      'Delete the plugin settings (user, repository, token, password…)',
    ];
    const icons = { run: '⏳', ok: '✅', error: '❌', warn: '⚠️', skip: '➖' };
    const list = contentEl.createEl('ul', { cls: 'vault-lock-steps' });
    const items = names.map((n) => list.createEl('li', { text: '⬜ ' + n }));
    const ui = { step: (i, st, d) => items[i].setText(`${icons[st] || '⬜'} ${names[i]}${d ? ' — ' + d : ''}`) };
    const result = contentEl.createDiv();
    try {
      const r = await this.plugin.resetGitHubAndPlugin(pw, ui);
      result.createEl('p', {
        cls: 'vault-lock-ok',
        text: (r.deleted
          ? `✅ Done. The repository ${r.repo} was deleted from GitHub with all its content and history. `
          : `✅ Done. The repository ${r.repo || ''} was not found on GitHub: check on the website in case the token had no access. `) +
          'The plugin is as if freshly installed. Your notes are still on this device, unencrypted.',
      });
    } catch (e) {
      result.createEl('p', { cls: 'vault-lock-error', text: '❌ ' + e.message });
    }
    const btns = contentEl.createDiv({ cls: 'vault-lock-buttons' });
    btns.createEl('button', { cls: 'mod-cta', text: 'Close' }).addEventListener('click', () => this.close());
    if (this.onDone) this.onDone();
  }

  onClose() {
    this.contentEl.empty();
  }
}

class ConfirmModal extends Modal {
  constructor(app, title, text, onOk, okText, cancelText) {
    super(app);
    this.titleText = title;
    this.text = text;
    this.onOk = onOk;
    this.okText = okText;
    this.cancelText = cancelText;
  }

  onOpen() {
    const { contentEl } = this;
    contentEl.createEl('h3', { text: this.titleText });
    contentEl.createEl('p', { text: this.text });
    const btns = contentEl.createDiv({ cls: 'vault-lock-buttons' });
    const ok = btns.createEl('button', { cls: 'mod-warning', text: this.okText || 'Confirm' });
    const cancel = btns.createEl('button', { text: this.cancelText || 'Cancel' });
    ok.addEventListener('click', () => { this.close(); this.onOk(); });
    cancel.addEventListener('click', () => this.close());
  }

  onClose() {
    this.contentEl.empty();
  }
}

// Names shown for the files directly inside the config folder.
const SETTINGS_LABELS = {
  'app.json': 'General options (editor, files and links…)',
  'appearance.json': 'Appearance options',
  'hotkeys.json': 'Hotkeys',
  'core-plugins.json': 'Core plugins turned on',
  'core-plugins-migration.json': 'Core plugins (older list)',
  'community-plugins.json': 'Community plugins turned on',
  'graph.json': 'Graph view',
  'bookmarks.json': 'Bookmarks',
  'types.json': 'Property types',
  'workspaces.json': 'Saved workspaces',
  'daily-notes.json': 'Daily notes',
  'templates.json': 'Templates',
  'page-preview.json': 'Page preview',
  'command-palette.json': 'Command palette',
  'canvas.json': 'Canvas',
  'backlink.json': 'Backlinks',
  'zk-prefixer.json': 'Unique note creator',
  'note-composer.json': 'Note composer',
  'switcher.json': 'Quick switcher',
  'webviewer.json': 'Web viewer',
  'workspace.json': 'Tab layout (computers)',
  'workspace-mobile.json': 'Tab layout (phones and tablets)',
};

// What the preview lets you choose: a whole plugin, a theme, a snippet, a settings file…
function settingsUnitOf(rel) {
  const segs = rel.split('/');
  if (segs[0] === 'plugins' && segs.length >= 3) return { key: 'plugin:' + segs[1], group: 'plugins', dir: segs[1], label: segs[1] };
  if (segs[0] === 'themes' && segs.length >= 2) return { key: 'theme:' + segs[1], group: 'appearance', label: 'Theme: ' + segs[1].replace(/\.css$/i, '') };
  if (segs[0] === 'snippets' && segs.length >= 2) return { key: 'file:' + rel, group: 'appearance', label: 'CSS snippet: ' + segs.slice(1).join('/') };
  if (segs.length > 1) return { key: 'dir:' + segs[0], group: 'options', label: 'Folder ' + segs[0] };
  return { key: 'file:' + rel, group: settingsKindOf(rel) || 'options', label: SETTINGS_LABELS[rel] || rel };
}

function sizeText(n) {
  if (n >= 1073741824) return (n / 1073741824).toFixed(2) + ' GB';
  if (n >= 1048576) return (n / 1048576).toFixed(1) + ' MB';
  if (n >= 1024) return Math.round(n / 1024) + ' KB';
  return n + ' bytes';
}

// "Download settings": what would change on this device, to choose before applying.
class SettingsPreviewModal extends Modal {
  constructor(app, plugin, plan, onApply) {
    super(app);
    this.plugin = plugin;
    this.plan = plan;
    this.onApply = onApply;
    this.working = false;
  }

  onOpen() {
    const { contentEl } = this;
    const p = this.plugin;
    const plan = this.plan;
    const ix = plan.rs.index;
    contentEl.addClass('vault-lock-settings-preview');
    contentEl.createEl('h3', { text: 'Obsidian settings from GitHub' });
    contentEl.createEl('p', {
      text: `Uploaded from ${ix.name ? '"' + ix.name + '"' : 'a device'} (${ix.plat === 'mobile' ? 'phone or tablet' : 'computer'}) on ${VaultLockPlugin.when(ix.t)}. ` +
        (plan.items.length ? 'Choose what to apply on this device:' : 'Nothing to apply.'),
    });
    if (plan.older) {
      contentEl.createEl('p', {
        cls: 'vault-lock-warning',
        text: '⚠️ This copy is older than one this device has already seen: someone may have taken the repository back to an earlier state. Apply it only if that was you.',
      });
    }
    if (plan.problems.length) {
      contentEl.createEl('p', {
        cls: 'vault-lock-warning',
        text: `⚠️ Left out, they did not pass the checks: ${plan.problems.map(([f, w]) => `${f} (${w})`).join(', ')}.`,
      });
    }

    // installed plugins: folder -> name
    const names = new Map();
    try {
      const cd = p.configDir();
      for (const m of Object.values((p.app.plugins && p.app.plugins.manifests) || {})) {
        if (m && typeof m.dir === 'string' && m.dir.startsWith(cd + '/plugins/')) names.set(m.dir.slice(cd.length + '/plugins/'.length).split('/')[0], m.name || m.id);
      }
    } catch (_) { /* folder names */ }
    const units = new Map();
    for (const it of plan.items) {
      const u = settingsUnitOf(it.rel);
      let x = units.get(u.key);
      if (!x) {
        const info = (u.dir && plan.pluginInfo && plan.pluginInfo[u.dir]) || {};
        x = {
          key: u.key,
          group: u.group,
          label: u.dir ? info.name || names.get(u.dir) || u.dir : u.label,
          rels: [],
          size: 0,
          isNew: u.dir ? !names.has(u.dir) : true,
          version: info.version && info.was && info.version !== info.was ? `${info.was} → ${info.version}` : info.version && !names.has(u.dir) ? info.version : '',
        };
        units.set(u.key, x);
      }
      x.rels.push(it.rel);
      x.size += it.size || 0;
      if (!u.dir && it.state !== 'new') x.isNew = false;
    }
    this.units = units;
    this.chosen = new Set(units.keys());
    this.boxes = [];
    const groups = [
      ['options', 'Obsidian options'],
      ['plugins', 'Community plugins'],
      ['appearance', 'Themes and CSS snippets'],
      ['layout', 'Tab layout'],
    ];
    const list = contentEl.createDiv({ cls: 'vault-lock-settings-list' });
    for (const [g, title] of groups) {
      const us = [...units.values()].filter((u) => u.group === g).sort((a, b) => a.label.localeCompare(b.label));
      if (!us.length) continue;
      list.createEl('h4', { text: title });
      for (const u of us) {
        const row = list.createEl('label', { cls: 'vault-lock-settings-row' });
        const cb = row.createEl('input', { type: 'checkbox' });
        cb.checked = true;
        cb.addEventListener('change', () => {
          if (cb.checked) this.chosen.add(u.key);
          else this.chosen.delete(u.key);
          this.applyBtn.disabled = this.working || !this.chosen.size;
        });
        this.boxes.push(cb);
        row.createSpan({ cls: 'vault-lock-settings-name', text: u.label });
        row.createSpan({
          cls: 'vault-lock-settings-tag',
          text: [u.isNew ? 'new' : 'changed', u.version || null, u.size >= 1024 ? sizeText(u.size) : null].filter(Boolean).join(' · '),
        });
      }
    }
    contentEl.createEl('p', {
      cls: 'setting-item-description',
      text: 'Nothing is deleted on this device. The plugins that change are turned off first, then Obsidian reloads to load the new settings.' +
        (p.coverWanted() ? ' After reloading, Vault Lock asks for your password as usual.' : ''),
    });
    this.statusEl = contentEl.createEl('p', { cls: 'vault-lock-info' });
    const btns = contentEl.createDiv({ cls: 'vault-lock-buttons' });
    this.applyBtn = btns.createEl('button', { cls: 'mod-cta', text: 'Apply and reload' });
    this.cancelBtn = btns.createEl('button', { text: 'Cancel' });
    this.applyBtn.disabled = !units.size;
    this.cancelBtn.addEventListener('click', () => this.close());
    this.applyBtn.addEventListener('click', async () => {
      if (this.working || !this.chosen.size) return;
      const rels = new Set();
      for (const k of this.chosen) for (const r of this.units.get(k).rels) rels.add(r);
      this.working = true;
      this.applyBtn.disabled = true;
      this.cancelBtn.disabled = true;
      for (const b of this.boxes) b.disabled = true;
      this.progress('starting…');
      await this.onApply(rels, this);
    });
  }

  progress(t) {
    if (this.statusEl) this.statusEl.setText('⏳ ' + t.charAt(0).toUpperCase() + t.slice(1));
  }

  finished(r) {
    this.working = false;
    if (!this.statusEl) return;
    if (!r.notWritten.length) {
      this.statusEl.setText(`✅ Applied: ${r.written} file(s). Reloading Obsidian…`);
      return;
    }
    this.statusEl.removeClass('vault-lock-info');
    this.statusEl.addClass('vault-lock-error');
    this.statusEl.setText(`⚠️ ${r.written} file(s) applied, ${r.notWritten.length} could not be written: ${shortList(r.notWritten, 3)}. Reload Obsidian to load what was applied.`);
    this.cancelBtn.disabled = false;
    this.cancelBtn.setText('Close');
    this.applyBtn.setText('Reload now');
    this.applyBtn.disabled = false;
    const fresh = this.applyBtn.cloneNode(true);
    this.applyBtn.replaceWith(fresh);
    this.applyBtn = fresh;
    fresh.addEventListener('click', () => this.plugin.reloadObsidian());
  }

  failed(msg) {
    this.working = false;
    if (!this.statusEl) return;
    this.statusEl.removeClass('vault-lock-info');
    this.statusEl.addClass('vault-lock-error');
    this.statusEl.setText('❌ ' + msg);
    this.cancelBtn.disabled = false;
    this.cancelBtn.setText('Close');
  }

  onClose() {
    this.contentEl.empty();
    this.statusEl = null;
  }
}

// ---------------------------------------------------------------------------
// Settings tab
// ---------------------------------------------------------------------------
class VaultLockSettingTab extends PluginSettingTab {
  constructor(app, plugin) {
    super(app, plugin);
    this.plugin = plugin;
    this.drafts = {}; // folder lists being edited (applied when the box loses focus)
  }

  // Closing the settings applies the folder lists still being edited.
  hide() {
    try { this.flushDrafts(); } catch (e) { console.error('[Vault Lock] settings', e); }
    if (typeof super.hide === 'function') super.hide();
  }

  flushDrafts() {
    const d = this.drafts || {};
    this.drafts = {};
    if (d.enc) this.applyLocalList('enc', d.enc, { silent: true });
    if (d.excl) this.applyLocalList('excl', d.excl, { silent: true });
    if (d.priv) this.applyPrivate(d.priv, { silent: true });
    if (d.sexcl) this.applySettingsExclude(d.sexcl);
  }

  // "Leave out" of the Obsidian settings: paths inside the config folder (".obsidian/" in front is dropped).
  async applySettingsExclude(list) {
    const p = this.plugin;
    const pre = p.configDir().toLowerCase() + '/';
    const next = [...new Map(list.map((x) => (x.toLowerCase().startsWith(pre) ? x.slice(pre.length) : x)).filter(Boolean).map((x) => [x.toLowerCase(), x])).values()];
    p.settings.settingsSync.exclude = next;
    await p.saveSettings();
  }

  static sameList(a, b) {
    return [...(a || [])].sort().join('\n') === [...(b || [])].sort().join('\n');
  }

  // What decides the layout of the page: it is drawn again only when one of these changes.
  shape() {
    const p = this.plugin;
    const s = p.settings;
    return [!(s.encryptFolders || []).length, p.canRememberKey(), p.localEncOn(), p.ownPrivate().join('|')].join(';');
  }

  // Something needs the password: create it (not set up yet) or type it (not loaded).
  needPw() {
    const p = this.plugin;
    if (!p.isConfigured()) {
      try { if (this.app.setting) this.app.setting.close(); } catch (_) { /* ignore */ }
      p.renderSetup();
      return;
    }
    if (p.status === 'unlocked' && !p.keys) p.needPassword();
  }

  // "Folders encrypted locally" ('enc') or "Folders not encrypted locally" ('excl'). A private folder
  // must stay encrypted locally: a change that would leave one out is refused.
  async applyLocalList(kind, next, opts = {}) {
    const p = this.plugin;
    const s = p.settings;
    const cur = kind === 'enc' ? s.encryptFolders : s.excludeEncrypt;
    if (VaultLockSettingTab.sameList(next, cur)) return;
    const enc = kind === 'enc' ? next : s.encryptFolders;
    const excl = kind === 'excl' ? next : s.excludeEncrypt;
    const lost = (s.privateLocal || []).filter((f) => !VaultLockPlugin.privateAllowed(f, enc, excl));
    if (lost.length) {
      new Notice(
        `Vault Lock: ${lost.join(', ')} ${lost.length > 1 ? 'are private folders' : 'is a private folder'} and must stay encrypted locally. ` +
          'Remove it from "Private folders" first. The list was not changed.',
        12000
      );
      if (!opts.silent) this.display();
      return;
    }
    const before = this.shape();
    if (kind === 'enc') s.encryptFolders = next;
    else s.excludeEncrypt = next;
    p.checkRememberAllowed();
    p.updateLockRibbon();
    await p.saveSettings();
    if (opts.silent) return;
    if (p.localEncOn() && p.isConfigured()) this.needPw();
    if (this.shape() !== before) this.display();
  }

  // "Private folders": asks the password, then encrypts the folders added with the private key
  // and lets the ones removed open with the vault again.
  applyPrivate(next, opts = {}) {
    const p = this.plugin;
    const s = p.settings;
    const cur = s.privateLocal || [];
    if (VaultLockSettingTab.sameList(next, cur)) return;
    const refuse = (msg) => {
      new Notice('Vault Lock: ' + msg + ' The private folders were not changed.', 12000);
      if (!opts.silent) this.display();
    };
    const bad = next.filter((f) => !VaultLockPlugin.privateAllowed(f, s.encryptFolders, s.excludeEncrypt));
    if (bad.length) {
      return refuse(
        `${bad.join(', ')}: not encrypted locally, so it cannot be private. A private folder must be inside "Folders encrypted locally"` +
          ((s.encryptFolders || []).length ? '.' : ' (and not in "Folders not encrypted locally").')
      );
    }
    if (!p.isConfigured()) return refuse('set the password first.');
    if (p.status !== 'unlocked') return refuse('unlock the vault first.');
    if (!p.vaultHdr()) return refuse('private folders need the Argon2id format: use "Upgrade the encryption to Argon2id" in the Password section.');
    const added = next.filter((f) => !cur.includes(f));
    const removed = cur.filter((f) => !next.includes(f));
    const parts = [];
    if (added.length) {
      parts.push(`${added.join(', ')} will be encrypted with the private key right away; from then on only the 🔒 button opens ` +
        `${added.length > 1 ? 'them' : 'it'}, always with the password.`);
    }
    if (removed.length) parts.push(`${removed.join(', ')} will open together with the vault again (still encrypted locally).`);
    new PasswordModal(this.app, {
      title: 'Change the private folders',
      text: parts.join(' ') + ' Enter your password.',
      button: 'Apply',
      run: (pw) => p.setPrivateList(pw, next),
      done: () => {
        new Notice(
          p.privateOn()
            ? 'Vault Lock: private folders updated and encrypted. Open them with the 🔒 button.'
            : 'Vault Lock: there are no private folders now.',
          8000
        );
        this.display();
      },
      cancel: () => this.display(),
    }).open();
  }

  // ------------------------------------------------------------------ building blocks
  // A section: its title (with its switch, if any) folds and unfolds it. Folded, it shows a summary.
  // Returns whether it is unfolded.
  section(c, key, name, desc, value, onChange, summary) {
    const open = this.isOpen(key);
    const st = new Setting(c).setName(name).setHeading();
    const d = open ? desc : summary || desc;
    if (d) st.setDesc(d);
    st.addExtraButton((b) => b.setIcon(open ? 'chevron-down' : 'chevron-right').setTooltip(open ? 'Fold' : 'Unfold').onClick(() => this.toggleOpen(key)));
    if (onChange) {
      st.addToggle((t) => t.setValue(!!value).onChange(async (v) => {
        if (v) this.setOpen(key, true); // turned on: unfolded, to configure it
        await onChange(v);
      }));
    }
    (st.infoEl || st.nameEl).addEventListener('click', () => this.toggleOpen(key));
    st.settingEl.addClass('vault-lock-section');
    st.settingEl.addClass('vault-lock-collapsible');
    if (open) st.settingEl.addClass('is-open');
    return open;
  }

  // Unfolded sections are remembered on this device ("Danger zone" always starts folded).
  isOpen(key) {
    if (key === 'danger') return !!this.dangerOpen;
    if (key === 'password' && !this.plugin.isConfigured()) return true; // "Set password" in sight
    return !!(this.plugin.settings.uiOpen || {})[key];
  }

  setOpen(key, v) {
    if (key === 'danger') { this.dangerOpen = v; return; }
    const s = this.plugin.settings;
    s.uiOpen = { ...(s.uiOpen || {}), [key]: !!v };
    this.plugin.saveSettings();
  }

  toggleOpen(key) {
    this.setOpen(key, !this.isOpen(key));
    this.display();
  }

  sub(c, text) {
    c.createDiv({ cls: 'vault-lock-subhead', text });
  }

  row(c, name, desc) {
    const st = new Setting(c).setName(name).setClass('vault-lock-sub');
    if (desc) st.setDesc(desc);
    return st;
  }

  // Folder list: one per line; onCommit runs when the box loses focus (or the settings close).
  folders(c, name, desc, list, placeholder, key, onCommit, disabled) {
    return this.row(c, name, desc).addTextArea((t) => {
      t.setPlaceholder(placeholder).setValue((list || []).join('\n'));
      t.inputEl.rows = 3;
      t.onChange((v) => { this.drafts[key] = VaultLockPlugin.parseFolders(v); });
      t.inputEl.addEventListener('blur', () => {
        const v = this.drafts[key];
        delete this.drafts[key];
        if (v) onCommit(v);
      });
      if (disabled) t.setDisabled(true);
    });
  }

  minutes(c, name, desc, get, set) {
    const p = this.plugin;
    return this.row(c, name, desc).addText((t) => {
      t.inputEl.type = 'number';
      t.inputEl.min = '0';
      t.setValue(String(get()));
      t.onChange(async (v) => {
        const n = parseInt(v, 10);
        set(isNaN(n) || n < 0 ? 0 : n);
        p.lastActivity = Date.now();
        await p.saveSettings();
      });
      t.inputEl.addEventListener('blur', () => t.setValue(String(get())));
    });
  }

  // ------------------------------------------------------------------ storage usage (2.1.4)
  // Under the status: the last measurement, measured again in the background when the page opens if it is
  // older than the last sync (or than a day), and with the Refresh button. Only this block is redrawn.
  storageBlock(c) {
    const p = this.plugin;
    const wrap = c.createDiv({ cls: 'vault-lock-storage' });
    this.storageEl = wrap;
    this.drawStorage(wrap);
    if (!this.storageBusy && p.storageStale() && this.canMeasure()) this.measureStorage(false);
  }

  canMeasure() {
    const p = this.plugin;
    return p.canSync() && p.status === 'unlocked' && !!p.keys && !p.syncing && !p.busy;
  }

  drawStorage(wrap) {
    const p = this.plugin;
    wrap.empty();
    const m = p.storageInfo();
    const when = (iso) => { try { return new Date(iso).toLocaleString([], { dateStyle: 'short', timeStyle: 'short' }); } catch (_) { return iso; } };
    const count = (n) => `${Number(n).toLocaleString()} file${n === 1 ? '' : 's'}`;
    let desc;
    if (m) {
      desc = `On GitHub now: ${sizeText(m.total)} in ${count(m.files)} (encrypted)` +
        (m.history ? ` · whole repository, with its history: about ${sizeText(m.history)}` : '') +
        ` · measured ${when(m.t)}. ` + this.listZipText(m);
    } else {
      desc = 'Not measured yet.';
    }
    if (this.storageBusy) desc = 'Measuring… ' + (m ? desc : '');
    else if (this.storageError) desc = `Could not measure: ${this.storageError} ` + (m ? desc : '');
    else if (!(p.status === 'unlocked' && p.keys)) desc += ' Unlock the vault to measure again.';
    new Setting(wrap)
      .setName('Storage usage')
      .setDesc(desc.trim())
      .addButton((b) => {
        b.setButtonText(m ? 'Refresh' : 'Measure').onClick(() => this.measureStorage(true));
        if (this.storageBusy || !this.canMeasure()) b.setDisabled(true);
      });
    if (!m) return;
    const rows = [
      ...m.folders.map((f) => ({ name: f.name, bytes: f.bytes, files: f.files })),
      m.top && m.top.files ? { name: 'Files at the top level', bytes: m.top.bytes, files: m.top.files, extra: true } : null,
      m.settings && m.settings.bytes ? { name: 'Obsidian settings (copy)', bytes: m.settings.bytes, files: m.settings.files, extra: true } : null,
      m.own ? { name: m.listZip ? 'Vault Lock (file list, compressed)' : 'Vault Lock (file list)', bytes: m.own, files: 0, extra: true } : null,
      m.other && m.other.files ? { name: 'Not made by Vault Lock', bytes: m.other.bytes, files: m.other.files, extra: true } : null,
    ].filter(Boolean);
    if (!rows.length) return;
    const max = Math.max(1, ...rows.map((r) => r.bytes));
    const list = wrap.createDiv({ cls: 'vault-lock-storage-list' });
    for (const r of rows) {
      const row = list.createDiv({ cls: 'vault-lock-storage-row' + (r.extra ? ' is-extra' : '') });
      row.createDiv({ cls: 'vault-lock-storage-name', text: r.name });
      const bar = row.createDiv({ cls: 'vault-lock-storage-bar' });
      const fill = bar.createDiv({ cls: 'vault-lock-storage-fill' });
      fill.style.width = `${Math.max(r.bytes > 0 ? 1 : 0, Math.round((r.bytes / max) * 100))}%`;
      row.createDiv({ cls: 'vault-lock-storage-size', text: sizeText(r.bytes) + (r.files ? ` · ${count(r.files)}` : '') });
    }
  }

  // 2.1.5: whether the file list on GitHub is compressed, and what it waits for if it is not.
  listZipText(m) {
    const p = this.plugin;
    if (m && m.listZip) return 'File list compressed.';
    if (p.listZipOk()) return 'File list: compressed from the next sync with changes.';
    const me = (p.settings.github.devices || {})[p.settings.github.deviceId];
    const names = p.listZipWaiting().map((n) => (me && n === me.name ? `${n} (this one)` : n));
    if (names.length) {
      const list = names.length > 1 ? `${names.slice(0, -1).join(', ')} and ${names[names.length - 1]}` : names[0];
      return `File list not compressed yet: it will be once ${list} ${names.length > 1 ? 'have' : 'has'} Vault Lock 2.1.5 or later and ${names.length > 1 ? 'have' : 'has'} synced.`;
    }
    return 'File list not compressed (this device cannot compress it).';
  }

  async measureStorage(manual) {
    const p = this.plugin;
    if (this.storageBusy) return;
    if (!this.canMeasure()) {
      if (manual) new Notice('Vault Lock: ' + (p.syncing || p.busy ? 'wait until the sync ends.' : 'unlock the vault and set up the sync with GitHub first.'), 8000);
      return;
    }
    this.storageBusy = true;
    this.storageError = null;
    if (this.storageEl) this.drawStorage(this.storageEl);
    let changed = false;
    try {
      const r = await p.measureStorage();
      changed = !!(r && r.foldersChanged);
    } catch (e) {
      this.storageError = (e && e.message) || String(e);
      if (manual) new Notice('Vault Lock: could not measure the storage: ' + this.storageError, 10000);
    } finally {
      this.storageBusy = false;
    }
    if (this.storageEl && this.storageEl.isConnected) this.drawStorage(this.storageEl);
    // the folders on GitHub changed: the devices table, further down, is drawn again too
    if (changed) p.refreshSettingTab();
  }

  // ------------------------------------------------------------------ devices table
  // One table: a row per folder (GitHub's first-level folders, the folders in any rule, the subfolders
  // you add and the new folders of this device), a column for GitHub and one per device.
  devicesTable(c) {
    const p = this.plugin;
    const g = p.settings.github;
    const me = p.myDevice();
    const myId = g.deviceId;
    this.sub(c, 'Devices connected to GitHub');
    if (!me) {
      this.row(c, 'This device', 'It has no name yet. Name it to choose which folders come here and to see your other devices. You can do it before connecting to GitHub: the name is added to the table on the first sync.')
        .addButton((b) => b.setButtonText('Name this device').setCta().onClick(() => this.here(() => p.nameThisDevice())));
      if ((g.excludeFolders || []).length) {
        c.createEl('p', {
          cls: 'setting-item-description vault-lock-sub-note',
          text: `Not synced on this device (list of an older version, moved to the table when this device has a name): ${g.excludeFolders.join(', ')}.`,
        });
      }
    } else {
      this.row(c, 'This device', `"${me.name}".`)
        .addButton((b) => b.setButtonText('Rename').onClick(() => this.here(() => this.renameDevice())));
    }
    const devs = p.activeDevices().sort(([a, x], [b, y]) => (a === myId ? -1 : b === myId ? 1 : x.name.localeCompare(y.name)));
    const rows = this.tableRows();
    if (!rows.length && devs.length <= 1) {
      c.createEl('p', { cls: 'setting-item-description vault-lock-sub-note', text: 'The folders appear here after the first sync.' });
    } else {
      const wrap = c.createDiv({ cls: 'vault-lock-devtable-wrap vault-lock-sub' });
      const table = wrap.createEl('table', { cls: 'vault-lock-devtable' });
      const head = table.createEl('tr');
      head.createEl('th', { text: 'Folder' });
      head.createEl('th', { text: 'GitHub' });
      for (const [id, e] of devs) head.createEl('th', { text: id === myId ? `${e.name} (this one)` : e.name });
      for (const path of rows) {
        const tr = table.createEl('tr');
        tr.createEl('td', { cls: 'vault-lock-devtable-folder', text: path });
        const gc = this.githubCell(path);
        this.cellEl(tr, gc, () => this.here(() => this.clickGitHub(path, gc)));
        for (const [id] of devs) {
          const dc = this.deviceCell(path, id);
          this.cellEl(tr, dc, () => this.here(() => this.clickDevice(path, id, dc)));
        }
      }
    }
    c.createEl('p', {
      cls: 'setting-item-description vault-lock-sub-note',
      text: '✓ = there · — = not there · ⏳ = waiting (for that device to confirm, or for the next sync) · ? = new folder of this device, not decided · empty = not on GitHub, nothing to sync. ' +
        'Click a cell to change it: your column = "Not on this device"; another device\'s column = it asks that device; GitHub on a folder of yours = "Only on this device".' +
        (g.lastSync ? ` GitHub as of the sync of ${new Date(g.lastSync).toLocaleString()}.` : ''),
    });
    if (me) {
      let val = '';
      this.row(c, 'Add a subfolder', 'To give a subfolder its own rule (for example Work/Clients). It appears in the table.')
        .addText((t) => t.setPlaceholder('Work/Clients').onChange((v) => { val = v; }))
        .addButton((b) => b.setButtonText('Add').onClick(async () => {
          const [x] = VaultLockPlugin.parseFolders(val);
          if (!x) return;
          if (!listHas(g.tableRows, x)) g.tableRows = [...(g.tableRows || []), x];
          await p.saveSettings();
          this.display();
        }));
    }
    for (const [id, e] of devs) {
      if (id === myId) continue;
      this.row(c, `Forget "${e.name}"`, 'Removes it from the table (do it after removing Vault Lock or Obsidian from it). It does not take its access away: for that, revoke its GitHub token or change the password.')
        .addButton((b) => b.setButtonText('Forget').setWarning().onClick(() =>
          new ConfirmModal(this.app, `Forget "${e.name}"?`, `"${e.name}" leaves the devices table on every device${e.onlyOn.length ? `, and its "Only on this device" folders (${e.onlyOn.join(', ')}) stop being reserved` : ''}. Continue?`, async () => {
            p.setDeviceField(e, 'removed', true);
            await p.saveSettings();
            p.scheduleRuleSync();
            this.display();
          }, 'Forget', 'Cancel').open()));
    }
  }

  // Rows of the table, sorted (subfolders right after their folder).
  tableRows() {
    const p = this.plugin;
    const g = p.settings.github;
    const m = new Map();
    const add = (x) => { if (x && !m.has(x.toLowerCase())) m.set(x.toLowerCase(), x); };
    for (const x of g.remoteFolders || []) add(x);
    for (const [, e] of p.activeDevices()) { for (const x of e.notOn) add(x); for (const x of e.onlyOn) add(x); }
    for (const x of [...(g.heldNew || []), ...(g.allowedNew || []), ...(g.tableRows || [])]) add(x);
    return [...m.values()].sort((a, b) => a.toLowerCase().localeCompare(b.toLowerCase()));
  }

  // Who has a path as "Only on this device" (that device's id), if anyone.
  onlyOwner(path) {
    for (const [id, e] of this.plugin.activeDevices()) if (VaultLockPlugin.inFolders(path, e.onlyOn)) return id;
    return null;
  }

  githubCell(path) {
    const p = this.plugin;
    const g = p.settings.github;
    const owner = this.onlyOwner(path);
    if (owner) {
      const pend = owner === g.deviceId && !listHas(g.onlyOnDone, path);
      return { s: pend ? '⏳' : '—', t: pend ? 'Deleted from GitHub on the next sync (only on this device)' : `Only on ${p.deviceName(owner)}` };
    }
    if (VaultLockPlugin.inFolders(path, g.heldNew)) return { s: '?', t: 'New folder of this device: click to decide' };
    if (VaultLockPlugin.inFolders(path, g.allowedNew)) return { s: '⏳', t: 'Uploaded on the next sync' };
    if (!this.onGitHub(path)) return { s: '—', t: 'Not on GitHub (at the last sync)', fixed: true };
    return { s: '✓', t: 'On GitHub' };
  }

  // 2.1.4: whether a row's folder was on GitHub at the last sync (its first-level folder was). A row can
  // come only from a rule (for example "Not on this device" for a folder deleted since): it was shown with ✓.
  // Before the first sync nothing is known, and every row counts as on GitHub, as before.
  onGitHub(path) {
    const g = this.plugin.settings.github;
    if (!g.lastSync) return true;
    return listHas(g.remoteFolders, String(path).split('/')[0]);
  }

  deviceCell(path, id) {
    const p = this.plugin;
    const g = p.settings.github;
    const e = g.devices[id];
    const owner = this.onlyOwner(path);
    if (owner) {
      return owner === id
        ? { s: '✓', t: id === g.deviceId ? 'Only on this device (click GitHub to upload it)' : 'Only on that device', fixed: id !== g.deviceId }
        : { s: '—', t: `Only on ${p.deviceName(owner)}`, fixed: true };
    }
    const localNew = VaultLockPlugin.inFolders(path, g.heldNew) || VaultLockPlugin.inFolders(path, g.allowedNew);
    if (localNew) return id === g.deviceId ? { s: '✓', t: 'On this device', fixed: true } : { s: '', t: 'Not on GitHub yet', fixed: true };
    if (VaultLockPlugin.inFolders(path, e.notOn)) {
      const exact = listHas(e.notOn, path);
      const done = VaultLockPlugin.inFolders(path, e.notOnDone);
      const conf = id === g.deviceId && VaultLockPlugin.inFolders(path, g.notOnConfirmed);
      return {
        s: done ? '—' : '⏳',
        t: done ? 'Not on this device' : conf ? 'Removed from this device after the next sync' : id === g.deviceId ? 'Waiting for your answer on this device' : 'Waiting for that device to confirm',
        inherited: !exact,
      };
    }
    // 2.1.4: a folder that is not on GitHub has nothing to sync on any device (its rules above can still be removed)
    if (!this.onGitHub(path)) return { s: '', t: 'Not on GitHub: nothing to sync', fixed: true };
    return { s: '✓', t: 'Synced there' };
  }

  cellEl(tr, cell, onClick) {
    const td = tr.createEl('td', { cls: 'vault-lock-devtable-cell' + (cell.fixed || cell.inherited ? ' is-fixed' : ''), text: cell.s });
    td.setAttribute('title', cell.t + (cell.inherited ? ' (set on a parent folder)' : ''));
    td.addEventListener('click', () => onClick());
    return td;
  }

  // Questions started from this page appear in its window (it can be a window of its own).
  async here(fn) {
    const p = this.plugin;
    const prev = p.askDoc;
    p.askDoc = (this.containerEl && this.containerEl.ownerDocument) || null;
    try {
      return await fn();
    } finally {
      p.askDoc = prev;
    }
  }

  async afterRuleChange() {
    const p = this.plugin;
    await p.saveSettings();
    p.scheduleRuleSync();
    this.display();
  }

  // GitHub column: "Only on this device" (on a folder of this device), or back to normal.
  async clickGitHub(path, cell) {
    const p = this.plugin;
    const g = p.settings.github;
    const me = p.myDevice();
    if (!me) return new Notice('Vault Lock: name this device first.', 8000);
    if (!(p.status === 'unlocked' && p.keys)) return new Notice('Vault Lock: unlock the vault first.', 8000);
    const owner = this.onlyOwner(path);
    if (cell.s === '?') {
      const roots = (g.heldNew || []).filter((x) => VaultLockPlugin.inFolders(path, [x]) || x.toLowerCase() === path.toLowerCase());
      if (await p.askNewFolders(roots.length ? roots : [path])) await this.afterRuleChange();
      return;
    }
    if (owner && owner !== g.deviceId) return new Notice(`Vault Lock: "${path}" is only on ${p.deviceName(owner)}: only that device can change it.`, 8000);
    if (owner === g.deviceId) {
      if (!listHas(me.onlyOn, path)) return new Notice('Vault Lock: that rule is set on a parent folder; change it there.', 8000);
      if (listHas(await p.missingOnly(), path)) return this.askMissingOnly(path);
      const others = p.activeDevices().filter(([id]) => id !== g.deviceId).map(([, e]) => e.name);
      const r = await p.askScreen({
        icon: '☁️',
        title: `Upload "${path}" to GitHub?`,
        text: [`It stops being only on this device: it is uploaded to GitHub${others.length ? ` and appears on ${others.join(', ')}` : ''} on their next sync.`],
        buttons: [{ text: 'Upload', value: 'ok', cta: true }, { text: 'Cancel', value: 'no' }],
      });
      if (r.value !== 'superseded') p.endQuestions();
      if (r.value !== 'ok') return;
      p.setDeviceField(me, 'onlyOn', listWithout(me.onlyOn, path));
      g.onlyOnDone = listWithout(g.onlyOnDone, path);
      if (!path.includes('/') && !listHas(g.allowedNew, path)) g.allowedNew = [...(g.allowedNew || []), path];
      return this.afterRuleChange();
    }
    // 2.1.13: also on a folder waiting to be uploaded (⏳): until 2.1.12 the click did nothing
    if (cell.s !== '✓' && !VaultLockPlugin.inFolders(path, g.allowedNew)) return;
    if (VaultLockPlugin.inFolders(path, me.notOn)) return new Notice(`Vault Lock: "${path}" is not on this device, so it cannot be only on it.`, 8000);
    const conflict = p.activeDevices().find(([id, e]) => id !== g.deviceId && e.onlyOn.some((x) => VaultLockPlugin.inFolders(x, [path])));
    if (conflict) return new Notice(`Vault Lock: part of "${path}" is only on ${conflict[1].name}.`, 8000);
    let n = 0;
    try { n = (await p.listFiles()).filter((f) => VaultLockPlugin.inFolders(f, [path])).length; } catch (_) { /* ignore */ }
    if (!n) return new Notice(`Vault Lock: "${path}" has no files on this device.`, 8000);
    const others = p.activeDevices().filter(([id]) => id !== g.deviceId).map(([, e]) => e.name);
    const r = await p.askScreen({
      icon: '🔒',
      title: `Keep "${path}" only on this device?`,
      text: [
        `Its ${n} file${n === 1 ? '' : 's'} stay here and are deleted from GitHub on the next sync.`,
        others.length ? `${others.join(', ')} will stop syncing it and ask whether to move their copies to the trash.` : '',
      ],
      warn: 'No copy stays on GitHub: if you lose this device, you lose these notes (the local backup only protects against damaged notes). GitHub still keeps them in the repository\'s history.',
      buttons: [{ text: 'Only on this device', value: 'ok', warning: true }, { text: 'Cancel', value: 'no' }],
    });
    if (r.value !== 'superseded') p.endQuestions();
    if (r.value !== 'ok') return;
    p.setDeviceField(me, 'onlyOn', [...me.onlyOn, path]);
    g.onlyOnDone = listWithout(g.onlyOnDone, path);
    g.allowedNew = listWithout(g.allowedNew, path);
    return this.afterRuleChange();
  }

  // 2.1.13: a rule "Only on this device" for a folder that is no longer here: it was renamed (the rule goes to
  // the new name, as when renaming it in Obsidian) or it no longer exists (the rule is removed).
  async askMissingOnly(path) {
    const p = this.plugin;
    const g = p.settings.github;
    const cut = path.indexOf('/');
    const root = cut < 0 ? path : path.slice(0, cut);
    const rest = cut < 0 ? '' : path.slice(cut); // a subfolder: the renamed one can be its first-level folder
    const files = await p.listFiles();
    const cand = [...new Map([...(g.allowedNew || []), ...(g.heldNew || [])].map((x) => [x.toLowerCase(), x + rest])).values()]
      .filter((x) => !this.onlyOwner(x) && files.some((f) => VaultLockPlugin.inFolders(f, [x])));
    const plain = (x) => x.toLowerCase().replace(/[^\p{L}\p{N}]/gu, '');
    cand.sort((a, b) => (plain(b) === plain(path)) - (plain(a) === plain(path)));
    const r = await p.askScreen({
      icon: '📁',
      title: `"${path}" is no longer on this device`,
      text: [
        'It has the rule "Only on this device".',
        cand.length ? 'If you renamed it, choose its new name: the rule goes to it, and it is not uploaded to GitHub.' : 'If it no longer exists, remove the rule.',
      ],
      buttons: [
        ...cand.slice(0, 4).map((x, i) => ({ text: `It is now "${x}"`, value: 'to:' + x, cta: i === 0 })),
        { text: 'Remove the rule', value: 'drop', warning: true },
        { text: 'Cancel', value: 'no' },
      ],
    });
    if (r.value !== 'superseded') p.endQuestions();
    if (String(r.value).startsWith('to:')) {
      const to = r.value.slice(3);
      p.followRename({ path: rest ? to.slice(0, to.length - rest.length) : to, children: [] }, root);
      g.allowedNew = listWithout(g.allowedNew, to);
      g.heldNew = listWithout(g.heldNew, to);
      new Notice(`Vault Lock: "${to}" is now only on this device. It is not uploaded to GitHub.`, 8000);
    } else if (r.value === 'drop') {
      const me = p.myDevice();
      p.setDeviceField(me, 'onlyOn', listWithout(me.onlyOn, path));
      g.onlyOnDone = listWithout(g.onlyOnDone, path);
      g.tableRows = listWithout(g.tableRows, path);
    } else return;
    return this.afterRuleChange();
  }

  // A device column: "Not on this device" for that device.
  async clickDevice(path, id, cell) {
    const p = this.plugin;
    const g = p.settings.github;
    const e = g.devices[id];
    if (!p.myDevice()) return new Notice('Vault Lock: name this device first.', 8000);
    if (!(p.status === 'unlocked' && p.keys)) return new Notice('Vault Lock: unlock the vault first.', 8000);
    if (cell.fixed) return new Notice('Vault Lock: ' + cell.t + '.', 6000);
    if (cell.inherited) return new Notice('Vault Lock: that rule is set on a parent folder; change it there.', 8000);
    const mine = id === g.deviceId;
    if (cell.s === '✓') {
      if (mine && this.onlyOwner(path) === id) return this.clickGitHub(path, this.githubCell(path));
      if (mine) {
        if (!(await p.confirmNotOnHere([path], true))) return; // added only if you confirm
      } else {
        p.setDeviceField(e, 'notOn', [...e.notOn, path]);
        new Notice(`Vault Lock: "${e.name}" will ask to confirm it on its next sync.`, 8000);
      }
      return this.afterRuleChange();
    }
    if (mine && cell.s === '⏳' && !VaultLockPlugin.inFolders(path, g.notOnConfirmed)) {
      await p.confirmNotOnHere([path], false); // a request from another device
      return this.afterRuleChange();
    }
    // back to "synced there"
    p.setDeviceField(e, 'notOn', listWithout(e.notOn, path));
    if (listHas(e.notOnDone, path)) p.setDeviceField(e, 'notOnDone', listWithout(e.notOnDone, path));
    if (mine) {
      g.notOnConfirmed = listWithout(g.notOnConfirmed, path);
      new Notice(`Vault Lock: "${path}" is downloaded again on the next sync.`, 8000);
    } else {
      new Notice(`Vault Lock: "${path}" goes back to "${e.name}" on its next sync.`, 8000);
    }
    return this.afterRuleChange();
  }

  async renameDevice() {
    const p = this.plugin;
    const me = p.myDevice();
    if (!me) return;
    const nm = await p.askDeviceName({ rename: true, title: 'Rename this device', value: me.name });
    p.endQuestions();
    const now = p.myDevice() || me; // 2.1.11: the table may have been refreshed meanwhile
    if (!nm || !nm.name || nm.name === now.name) return;
    p.setDeviceField(now, 'name', nm.name);
    return this.afterRuleChange();
  }

  // ------------------------------------------------------------------ page
  display() {
    const c = this.containerEl;
    const p = this.plugin;
    const s = p.settings;
    const g = s.github;
    c.empty();
    this.drafts = {};
    const configured = p.isConfigured();
    const unlocked = p.status === 'unlocked';
    const withKey = unlocked && !!p.keys;

    const me = p.myDevice();
    const time = (iso) => { try { return new Date(iso).toLocaleString([], { dateStyle: 'short', timeStyle: 'short' }); } catch (_) { return iso; } };
    const pwSummary = !configured
      ? 'Not set yet.'
      : ['Set', s.rememberKey && p.canRememberKey() ? 'remembered on this device' : null].filter(Boolean).join(' · ') + '.';
    const encList = s.encryptFolders || [];
    const im = Number(s.inactivityMinutes) || 0;
    const localSummary = !s.localEncrypt
      ? 'Off: notes are normal .md files on this device.'
      : ['On', encList.length ? encList.join(', ') : 'the whole vault', p.ownPrivate().length ? 'private: ' + p.ownPrivate().join(', ') : null,
        im ? `encrypts after ${im} min` : 'no automatic encryption'].filter(Boolean).join(' · ') + '.';
    const sm = p.syncIdleMinutes();
    const syncSummary = !g.enabled
      ? 'Off: nothing is uploaded or downloaded.'
      : ['On', g.owner && g.repo ? `${g.owner}/${g.repo}` : 'repository not set', me ? `this device: ${me.name}` : 'this device has no name yet',
        g.lastSync ? `last sync ${time(g.lastSync)}` : 'not synced yet', sm ? `syncs after ${sm} min` : 'no automatic sync'].join(' · ') + '.';
    const closeSummary = s.askOnClose ? 'On: asks what to do when you click the X.' : 'Off: applies local encryption and sync without asking.';

    c.createEl('h2', { text: 'Vault Lock ' + ((p.manifest && p.manifest.version) || '') });
    c.createEl('p', { cls: 'setting-item-description', text: 'by LiroLabs' });
    new Setting(c)
      .setName('Status')
      .setDesc(p.statusText() + (configured || s.localEncrypt || g.enabled ? '' : ' Turn on "Local encryption" or "Sync with GitHub" to start.'));
    // 2.1.4: what the repository takes on GitHub, right under the status
    if (g.enabled && (g.owner || '').trim() && (g.repo || '').trim()) this.storageBlock(c);
    // copies of the notes that Vault Lock does not control
    const cloud = p.cloudFolder();
    if (cloud && (s.localEncrypt || g.enabled)) {
      new Setting(c)
        .setName(`⚠️ This vault is inside ${cloud}`)
        .setDesc(
          `${cloud} uploads the files as they are on this disk: notes that are not encrypted here (and the encrypted ones while the vault is open) ` +
            `reach ${cloud} readable. Vault Lock only protects the copy on GitHub and, while locked, what it encrypts on this device.`
        );
    }
    if (s.localEncrypt && p.fileRecoveryOn()) {
      new Setting(c)
        .setName('⚠️ File recovery keeps readable copies')
        .setDesc(
          'Obsidian\'s core plugin "File recovery" saves complete copies of your notes outside the vault (for 7 days by default), ' +
            'also of the notes Vault Lock encrypts on this device, private folders included. If that matters, turn it off in Settings → Core plugins → File recovery.'
        );
    }

    // ================================================================ Password
    if ((s.localEncrypt || g.enabled) &&
        this.section(c, 'password', 'Password', 'Used by local encryption and by the sync: the copy on GitHub and the GitHub token are encrypted with it.', undefined, null, pwSummary)) {
      if (!configured) {
        this.row(
          c,
          'Set password',
          'Not set yet: nothing is encrypted or synced until you set it.' +
            (g.enabled ? ' New device, with the vault already on GitHub? Do not create a new password: use "Download vault from GitHub" below, in "Sync with GitHub".' : '')
        ).addButton((b) => b.setButtonText('Set password').setCta().onClick(() => this.needPw()));
      } else if (p.keys) {
        this.row(c, 'Change password', `At least ${MIN_PW} characters, or a passphrase of 4 or more random words (the safest).`)
          .addButton((b) => b.setButtonText('Change…').onClick(() => new ChangePasswordModal(this.app, p).open()));
        let kd = 'Argon2id.';
        try {
          const k = readV2Header(p.keys.hdr);
          kd = `Argon2id, ${Math.round(k.m / 1024)} MiB, ${k.t} passes. With a passphrase of several random words, guessing it is out of reach.`;
        } catch (_) { /* ignore */ }
        this.row(c, 'Key derivation', kd);
      } else {
        this.row(c, 'Password not loaded', 'Needed to encrypt, sync, or change the password or the token.')
          .addButton((b) => b.setButtonText('Enter password').onClick(() => p.needPassword()));
      }
      if (configured) {
        const canRemember = p.canRememberKey();
        this.row(
          c,
          'Remember the password on this device',
          canRemember
            ? 'When Obsidian opens, the password is not asked. ' +
                (p.safeStorage()
                  ? 'The key is stored on this device, outside the vault and protected by your system user.'
                  : p.fsx && p.fsx.isNode
                    ? '⚠️ On this computer the key is stored outside the vault WITHOUT system protection (no keyring): anyone who can read this user\'s app data could decrypt your GitHub copy.'
                    : Platform && Platform.isIosApp
                      ? 'The key is stored outside the vault, encrypted with a key that the system keeps in the iPhone/iPad keychain (not synced). Anyone who can use this device unlocked can still open your vault.'
                      : '⚠️ The key is stored outside the vault, encrypted with a key kept by the app: it protects less than on a computer. Anyone who can read this device\'s app data could decrypt your GitHub copy.') +
                ' Private folders always ask for the password. Per-device setting.'
            : 'Not available while notes are encrypted on this device with the vault key (it would make that encryption pointless). ' +
                'Private folders do not count: they have their own key, which is never remembered.'
        ).addToggle((t) =>
          t.setValue(canRemember && !!s.rememberKey).setDisabled(!canRemember).onChange(async (v) => {
            s.rememberKey = v;
            await p.saveSettings();
            if (!v) p.forgetRememberedKey();
            else if (p.keys) p.rememberKeysIfAllowed();
            else this.needPw();
          })
        );
      }
    }

    // ================================================================ Local encryption
    const ownPriv = p.ownPrivate();
    const privClosed = ownPriv.length > 0 && !p.privateOpen;
    const localOpen = this.section(
      c,
      'local',
      'Local encryption',
      s.localEncrypt
        ? 'On: the folders below (or, with the list empty, the whole vault) are stored encrypted on this device. The 🔒 button shows the state (closed = encrypted, open = decrypted) and encrypts or decrypts.'
        : 'Off: notes are normal .md files on this device, as in Obsidian.',
      s.localEncrypt,
      async (v) => {
        if (!v && privClosed) {
          new Notice('Vault Lock: open the private folders with the 🔒 button first (it asks your password).', 10000);
          this.display();
          return;
        }
        const prevOwn = p.ownPrivate();
        s.localEncrypt = v;
        if (!v) {
          s.privateLocal = []; // they are decrypted and stop being private
          if (prevOwn.length) await p.leavePrivate(prevOwn);
        }
        p.checkRememberAllowed();
        await p.saveSettings();
        p.updateLockRibbon();
        if (v) this.needPw();
        this.display();
      },
      localSummary
    );
    const others = (g.privateFolders || []).filter((f) => !ownPriv.includes(f));
    const othersNote = () => {
      if (!others.length) return;
      c.createEl('p', {
        cls: 'setting-item-description vault-lock-sub-note',
        text: `Private folders set on another device (kept encrypted here too; the 🔒 button opens them): ${others.join(', ')}.`,
      });
    };
    if (s.localEncrypt && localOpen) {
      this.sub(c, 'Folders');
      this.folders(
        c,
        'Folders encrypted locally',
        'One folder per line. Empty = the whole vault. With folders, only those are encrypted on this device and the rest stays as normal .md files (much faster to open). Per-device setting.',
        s.encryptFolders,
        'Personal\nWork/Clients',
        'enc',
        (v) => this.applyLocalList('enc', v)
      );
      const v2 = !!p.vaultHdr();
      this.folders(
        c,
        'Private folders',
        'One folder per line, inside the folders encrypted locally. Empty = none. Besides being encrypted, they are NOT decrypted when Obsidian opens: ' +
          'only the 🔒 button opens them, always with the password. Their key is never remembered, so they stay protected even with "Remember the password". ' +
          'Inactivity and closing Obsidian encrypt them again. Changing the list asks your password. Repository setting: your other devices keep them encrypted too.' +
          (!configured ? ' Set the password first.' : '') +
          (privClosed ? ' 🔒 They are closed now.' : ''),
        s.privateLocal,
        'Personal/Health',
        'priv',
        (v) => this.applyPrivate(v),
        !configured || !v2 || !unlocked
      );
      if (!(s.encryptFolders || []).length) {
        this.folders(
          c,
          'Folders not encrypted locally',
          'With the whole vault encrypted: one folder per line, never encrypted on this device (faster; for notes without sensitive data). Per-device setting.',
          s.excludeEncrypt,
          'Templates\nResources/Public',
          'excl',
          (v) => this.applyLocalList('excl', v)
        );
      }
      othersNote();

      this.sub(c, 'Local backup');
      this.row(
        c,
        'Local backup of encrypted notes',
        'Keeps the latest copy of each note that is encrypted on this device in the hidden folder .vaultlock-backup inside the ' +
          'vault, encrypted with the same key (private notes with the private key). If an encrypted note gets damaged (for example, ' +
          'edited outside Obsidian), it is restored from there, even without GitHub. The copies are never decrypted or synced, and ' +
          'one is only rewritten when its note changes. Turning it off deletes the folder.'
      ).addToggle((t) =>
        t.setValue(s.localBackup !== false).onChange(async (v) => {
          s.localBackup = v;
          if (!v) await p.clearBackups();
          await p.saveSettings();
          if (v) {
            p.checkPrivateLeftovers().catch(() => {});
            new Notice('Vault Lock: local backup on. Closed private folders are copied now; the rest the next time they are encrypted or decrypted.', 10000);
          }
        })
      );

      this.sub(c, 'Automatic encryption');
      this.minutes(
        c,
        'Encrypt after X minutes of inactivity',
        (p.isMobileLike
          ? "If you don't touch the app for this long (or come back to it after that time), it encrypts. "
          : "If you don't use Obsidian for this long (window unfocused or idle), it encrypts. ") +
          'Open private folders are encrypted too. With the sync on, it also uploads your changes first (afterwards the key is forgotten until you type the password). ' +
          'Independent of "Sync after X minutes of inactivity". 0 = disabled.',
        () => s.inactivityMinutes,
        (n) => { s.inactivityMinutes = n; }
      );

      this.sub(c, 'Encrypt now');
      this.row(c, 'Apply now', 'Same as the 🔒 button in the sidebar. After encrypting, you will need the password to see the notes again.')
        .addButton((b) => b.setButtonText('Encrypt').onClick(() => p.encryptNow()));
    } else if (localOpen) {
      othersNote();
    }

    // ================================================================ Sync with GitHub
    const syncOpen = this.section(
      c,
      'sync',
      'Sync with GitHub',
      g.enabled
        ? 'On: two-way sync, always encrypted. It syncs when Obsidian opens (if "Download changes when unlocking" is on), after the inactivity time set below, when Obsidian closes and with the 🔄 button.'
        : 'Off: nothing is uploaded or downloaded.',
      g.enabled,
      async (v) => {
        g.enabled = v;
        p.changeSeq++;
        await p.saveSettings();
        await p.writeConfigBackup();
        if (v) this.needPw();
        this.display();
      },
      syncSummary
    );
    if (g.enabled && syncOpen) {
      this.sub(c, 'GitHub sync');
      c.createEl('p', {
        cls: 'setting-item-description vault-lock-sub-note',
        text: 'GitHub does not accept your account password: you need a fine-grained personal access token with access to this repository only ' +
          'and the "Contents: Read and write" permission. Use a private repository. The token is stored encrypted with your password.',
      });
      this.row(c, 'GitHub user or organization')
        .addText((t) => t.setPlaceholder('my-user').setValue(g.owner).onChange(async (v) => { g.owner = v.trim(); await p.saveSettings(); await p.writeConfigBackup(); }));
      if (g.legacyRepo) {
        const lr = `${g.legacyRepo.owner}/${g.legacyRepo.repo}`;
        this.row(
          c,
          '⚠️ Move to the 2.0 format',
          `${lr} uses the format of Vault Lock 1.x, which shows the names of your files and folders on GitHub; 2.0 does not sync with it. ` +
            '1) Create a new private repository on GitHub, empty (without README). 2) Give your token access to it, keeping its access to ' +
            `${lr}. 3) Type its name in "Repository" below and sync: everything is copied there with the names hidden, also what is not on this ` +
            `device. 4) Check it, and delete ${lr} on GitHub (its history still shows the old names).`
        );
      }
      this.row(c, 'Repository', 'Name of a private repository: empty (created without README) or already used by Vault Lock 2.0.')
        .addText((t) => t.setPlaceholder('my-encrypted-vault').setValue(g.repo).onChange(async (v) => { g.repo = v.trim(); await p.saveSettings(); await p.writeConfigBackup(); }));
      this.row(c, 'Branch')
        .addText((t) => t.setPlaceholder('main').setValue(g.branch).onChange(async (v) => { g.branch = v.trim() || 'main'; await p.saveSettings(); await p.writeConfigBackup(); }));
      this.row(
        c,
        'Personal access token',
        withKey
          ? (p.token ? 'A token is saved. Type a new one to replace it.' : 'Paste your token here (starts with github_pat_…).')
          : configured
            ? 'Unlock the vault to enter it.'
            : 'Set the password first (or use "Download vault from GitHub", which also asks for the token).'
      ).addText((t) => {
        t.inputEl.type = 'password';
        t.setPlaceholder(p.token ? '•••••••• (saved)' : 'github_pat_…');
        t.setDisabled(!withKey);
        t.onChange(async (v) => { if (v.trim()) await p.setToken(v); });
      });
      this.row(c, 'Commit message', '{{date}} is replaced with the date and time. It is visible on GitHub: do not put note names in it.')
        .addText((t) => t.setValue(g.commitMessage).onChange(async (v) => { g.commitMessage = v; await p.saveSettings(); }));
      this.row(c, 'Download changes when unlocking', 'Fetches what you changed on another device before opening the notes.')
        .addToggle((t) => t.setValue(g.syncOnUnlock).onChange(async (v) => { g.syncOnUnlock = v; await p.saveSettings(); }));
      this.row(c, 'Test connection', 'Checks the repository and the token.').addButton((b) =>
        b.setButtonText('Test connection').onClick(async () => {
          try { new Notice(await p.testGitHub(), 8000); } catch (e) { new Notice('Error: ' + e.message, 10000); }
        })
      );
      if (!configured) {
        this.row(c, 'Download vault from GitHub', 'For a new device: downloads the encrypted copy you uploaded from another device and decrypts it, with your usual password.')
          .addButton((b) => b.setButtonText('Download…').setCta().onClick(() => {
            try { if (this.app.setting) this.app.setting.close(); } catch (_) { /* ignore */ }
            p.renderClone();
          }));
      }
      this.row(
        c,
        'Restart sync',
        'Forgets what was synced last time. The next sync uploads what is on this device and downloads what is on GitHub, deleting nothing on either side. ' +
          'Use it if you emptied the repository by hand, if you took it back to an earlier version on purpose, or if something does not add up. ' +
          '(If you delete the repository and create another one, there is no need: it is detected automatically.)' +
          (g.legacyRepo ? ` It also forgets ${g.legacyRepo.owner}/${g.legacyRepo.repo}: what is only there would not be copied.` : '')
      ).addButton((b) => b.setButtonText('Restart').onClick(() => p.resetSyncHistory()));

      this.devicesTable(c);

      this.sub(c, 'Automatic sync');
      this.minutes(
        c,
        'Sync after X minutes of inactivity',
        (p.isMobileLike
          ? "If you don't touch the app for this long (or come back to it after that time), "
          : "If you don't use Obsidian for this long (window unfocused or idle), ") +
          'it uploads your changes to GitHub: once per period of inactivity, and only if something changed. ' +
          'Independent of the encryption time: for example, sync after 10 minutes and encrypt after 60. ' +
          `0 = disabled; minimum ${SYNC_IDLE_MIN} minutes.`,
        () => s.syncIdleMinutes,
        (n) => { s.syncIdleMinutes = n > 0 ? Math.max(SYNC_IDLE_MIN, n) : 0; }
      );
      this.row(
        c,
        'Quick access when opening',
        'Before syncing when Obsidian opens, shows two buttons: "⚡ Quick access" opens the notes at once and syncs later, ' +
          'in the background; "🔄 Sync and access" syncs first, as without this option. Only if "Download changes when unlocking" is on. ' +
          '(This device: ' + (p.isMobilePlatform() ? 'phone or tablet' : 'computer') + '.)'
      ).addDropdown((d) =>
        d.addOption('off', 'Off (always sync first)')
          .addOption('mobile', 'Phones and tablets')
          .addOption('all', 'All devices')
          .setValue(s.quickAccess || 'mobile')
          .onChange(async (v) => { s.quickAccess = v; await p.saveSettings(); })
      );
      this.minutes(
        c,
        'Sync after quick access (minutes)',
        'After "⚡ Quick access", the sync with GitHub runs this many minutes later, in the background, as soon as you have not touched anything for 20 seconds ' +
          '(if you leave the app and come back later, when you come back). The 🔄 button syncs at any moment. Minimum 1.',
        () => s.quickSyncMinutes,
        (n) => { s.quickSyncMinutes = n >= 1 ? n : 1; }
      );

      this.sub(c, 'Sync now');
      this.row(c, 'Apply now', 'Same as the 🔄 button in the sidebar. ' + (g.lastSync ? 'Last sync: ' + new Date(g.lastSync).toLocaleString() + '.' : 'Not synced yet.'))
        .addButton((b) => b.setButtonText('Sync').onClick(async () => { await this.here(() => p.syncNowWithNotice()); this.display(); }));

      const hb = g.heldBig || [];
      this.minutes(
        c,
        'Largest file to upload (MB)',
        'Larger files are not uploaded from this device: they stay here, you are told which ones, and everything else is synced. GitHub refuses very large uploads, ' +
          `and an encrypted file takes about 1.8 times its size when it is sent. Default: ${MAX_UPLOAD_MB}. 0 = no limit (what GitHub refuses is skipped).` +
          (hb.length ? ` Not uploaded now: ${hb.slice(0, 10).map((x) => `${x.p} (${sizeText(x.s)})`).join(', ')}${hb.length > 10 ? '…' : ''}.` : ''),
        () => s.maxUploadMB,
        (n) => {
          if (n !== s.maxUploadMB) { p.bigRefused = null; p.changeSeq++; } // the next sync looks at them again
          s.maxUploadMB = n;
        }
      );

      this.sub(c, 'Conflicts');
      this.row(
        c,
        'Conflict resolution',
        'What to do when a note changed both on this device and on another one since they last synced. ' +
          '"Automatically merge" combines the changes of both devices when they are in different parts of the note (line by line, against the last version both had); ' +
          'if both changed the same lines, your version stays and GitHub\'s is saved as "(conflict …)". ' +
          '"Create conflict file" always does the latter. Only Markdown notes are merged; other files always get a conflict copy.'
      ).addDropdown((d) =>
        d.addOption('merge', 'Automatically merge')
          .addOption('file', 'Create conflict file')
          .setValue(s.conflictMode || 'merge')
          .onChange(async (v) => { s.conflictMode = v; await p.saveSettings(); })
      );
      this.row(
        c,
        'Fields that never cause a conflict',
        'If a note changes on two devices and the two copies differ only in these front matter fields (for example the date and hash that Linter writes on each device), ' +
          'it is not a conflict: the copy already on GitHub is kept and no "(conflict …)" copy is made. Separated by commas; empty = every difference is a conflict. ' +
          `Default: ${CONFLICT_FREE_DEFAULT}.`
      ).addText((t) =>
        t.setPlaceholder(CONFLICT_FREE_DEFAULT)
          .setValue(s.conflictFreeFields)
          .onChange(async (v) => { s.conflictFreeFields = v; await p.saveSettings(); })
      );
      if (unlocked) {
        this.row(c, 'Remove identical conflict copies', 'Deletes "(conflict …)" files whose content is the same as the original note, or that differ only in the fields above. Keeps the ones with real changes.')
          .addButton((b) => b.setButtonText('Clean up').onClick(() => p.cleanConflictCopies()));
      }
    }

    // ================================================================ Obsidian settings between devices (2.1)
    if (g.enabled) {
      const ss = s.settingsSync;
      const parts = [['options', 'options'], ['plugins', 'plugins'], ['appearance', 'themes and snippets'], ['layout', 'tab layout']]
        .filter(([k]) => ss.kinds[k]).map(([, t]) => t);
      const osSummary = [
        parts.length ? 'Copies ' + parts.join(', ') : 'Nothing selected',
        ss.lastUp ? `uploaded from here ${time(ss.lastUp)}` : null,
        ss.lastDown ? `applied here ${time(ss.lastDown)}` : null,
      ].filter(Boolean).join(' · ') + '.';
      if (this.section(
        c,
        'osettings',
        'Obsidian settings between devices',
        'Copies Obsidian\'s own settings (the .obsidian folder: options, hotkeys, plugins with their settings, themes and CSS snippets) through your GitHub repository, ' +
          'encrypted like your notes, to set up another device the same way. Only when you ask: upload them from one device and download them on another.',
        undefined,
        null,
        osSummary
      )) {
        this.sub(c, 'What this device copies');
        const kind = (k, name, desc) =>
          this.row(c, name, desc).addToggle((t) => t.setValue(!!ss.kinds[k]).onChange(async (v) => { ss.kinds[k] = v; await p.saveSettings(); }));
        kind('options', 'Obsidian options',
          'The files directly inside .obsidian: general options, hotkeys, core plugins and their settings (daily notes, templates, graph, bookmarks, saved workspaces, property types…).');
        kind('plugins', 'Community plugins',
          'Each installed plugin (its code and its settings) and which ones are turned on. Vault Lock itself is never copied: install it by hand on each device.');
        kind('appearance', 'Themes and CSS snippets', 'Appearance options, themes and CSS snippets.');
        kind('layout', 'Tab layout',
          'The open tabs, splits and sidebars. Computers share one layout, and phones and tablets another. Off by default: each device usually keeps its own.');
        this.folders(
          c,
          'Leave out',
          'Paths inside .obsidian, one per line, that this device never uploads or applies: a plugin (plugins/obsidian-git), one file (plugins/copilot/data.json) or a theme (themes/Minimal). ' +
            'What this device leaves out stays on GitHub as it is, for your other devices. Per-device setting.',
          ss.exclude,
          'plugins/obsidian-git\nplugins/copilot/data.json',
          'sexcl',
          (v) => this.applySettingsExclude(v)
        );
        this.row(c, 'Tell me when there are new settings', 'After a sync, a message says when GitHub has settings uploaded from another device that this device has not applied.')
          .addToggle((t) => t.setValue(ss.notify !== false).onChange(async (v) => { ss.notify = v; await p.saveSettings(); }));
        this.sub(c, 'Copy now');
        this.row(
          c,
          'Upload this device\'s settings',
          'Replaces the copy on GitHub with what is selected above, encrypted with your password. ' +
            (ss.lastUp ? `Last upload from here: ${time(ss.lastUp)}. ` : '') +
            'Update Vault Lock to 2.1 on all your devices first: earlier versions remove the settings folder from GitHub when they sync.'
        ).addButton((b) => b.setButtonText('Upload').onClick(async () => { await p.uploadSettingsWithNotice(); this.display(); }));
        this.row(
          c,
          'Download settings to this device',
          'Shows what would change, lets you choose, applies it and reloads Obsidian. Nothing is deleted on this device.' +
            (ss.lastDown ? ` Last applied here: ${time(ss.lastDown)}.` : '')
        ).addButton((b) => b.setButtonText('Download…').setCta().onClick(() => {
          try { if (this.app.setting) this.app.setting.close(); } catch (_) { /* ignore */ }
          p.downloadSettingsWithPreview();
        }));
      }
    }

    // ================================================================ Close Obsidian
    if (!p.isMobileLike) {
      const closeOpen = this.section(
        c,
        'close',
        'Close Obsidian',
        s.askOnClose
          ? `On: when you click the X, a window offers "Save and close" (what is on above: local encryption and sync), "Close now" (skips both, for a quick close) ` +
              `and "Don't close". With no answer within ${CLOSE_ASK_S} s, "Save and close" applies. The window only appears when there is something to do.`
          : 'Off: when you click the X, what is on above (local encryption and sync) applies without asking.',
        !!s.askOnClose,
        async (v) => {
          s.askOnClose = v;
          await p.saveSettings();
          this.display();
        },
        closeSummary
      );
      if (closeOpen) {
        this.row(
          c,
          'Protection when closing with the X',
          p.closeGuard
            ? '✅ Active: when Obsidian closes, the window is held until encryption and sync have finished. If nothing changed since the last sync, GitHub is not contacted.'
            : '⚠️ Not available (' + (p.guardError || 'unknown') + '). Files are still encrypted on close by the emergency encryption, but there may not be time to sync with GitHub.'
        );
        this.row(c, 'Close log', 'What happened during the last closes. Stored in .obsidian/plugins/vault-lock-crypt/close-log.txt').addButton((b) =>
          b.setButtonText('Show last lines').onClick(() => {
            let txt = '(empty)';
            try { txt = fs.readFileSync(p.logPath(), 'utf8').trim().split('\n').slice(-15).join('\n') || txt; } catch (_) { /* ignore */ }
            const m = new Modal(this.app);
            m.contentEl.createEl('h3', { text: 'Close log' });
            m.contentEl.createEl('pre', { cls: 'vault-lock-log', text: txt });
            m.open();
          })
        );
      }
    }

    // ================================================================ Advanced (collapsible)
    if (this.section(c, 'advanced', 'Advanced', '', undefined, null, 'Real modification dates, key derivation time, restore dates from a copy.')) {
      this.row(
        c,
        'Keep real modification dates',
        'Encrypting, decrypting and syncing do not change the notes\' modification date (file.mtime), on other devices either: the encrypted file list on GitHub keeps the real date of each file (and the creation date, which templates can ask for with createdTime). Useful in bases and date searches.'
      ).addToggle((t) => t.setValue(s.keepTimes !== false).onChange(async (v) => { s.keepTimes = v; await p.saveSettings(); }));
      this.row(
        c,
        'Measure the key derivation on this device',
        'Times Argon2id (64 MiB, 3 passes) here. That is what opening Obsidian costs when you type the password; it does not run with a remembered password, nor when closing.'
      ).addButton((b) =>
        b.setButtonText('Measure').onClick(async () => {
          b.setDisabled(true);
          try { await p.measureKdf(); } finally { b.setDisabled(false); }
        })
      );
      if (p.fsx && p.fsx.isNode) {
        let dirVal = '';
        let dirText = null;
        this.row(
          c,
          'Restore dates from a copy',
          'If you have an old copy of the vault (unencrypted, or encrypted by Vault Lock with the same password), ' +
            'the notes that are still identical to the copy get back their modification and creation dates if the copy\'s are older. ' +
            'Notes that have changed since then (by Linter, for example) keep their modification date but get the copy\'s creation date. ' +
            'The creation date is the copy\'s "created" property, or the file\'s date if it has none; it is also set in Windows ' +
            '(with PowerShell) and in the note\'s "created" property, if that holds a later date. ' +
            'Restored dates are uploaded to GitHub on the next sync.'
        )
          .addText((t) => {
            dirText = t;
            t.setPlaceholder('C:\\Backups\\MyVault').onChange((v) => { dirVal = v; });
          })
          .addButton((b) =>
            b.setButtonText('Choose…').onClick(async () => {
              const d = await p.pickFolder();
              if (d) { dirVal = d; dirText.setValue(d); }
            })
          )
          .addButton((b) =>
            b.setButtonText('Restore').setCta().onClick(async () => {
              b.setDisabled(true);
              try { await p.importDatesWithNotice(dirVal); } finally { b.setDisabled(false); }
            })
          );
      }
    }

    // ================================================================ Danger zone
    const canDisable = configured && unlocked;
    const repoSet = unlocked && !!(g.owner || g.repo);
    if ((canDisable || repoSet) && this.section(c, 'danger', 'Danger zone', '', undefined, null, 'Disable protection · delete the repository and the settings.')) {
      if (canDisable) {
        this.row(
          c,
          'Disable protection',
          'Leaves the files decrypted, stops asking for the password and turns off local encryption and sync. Do this before uninstalling the plugin.'
        ).addButton((b) =>
          b.setButtonText('Disable').setWarning().onClick(() =>
            new ConfirmModal(this.app, 'Disable protection', 'Files will be left unencrypted on disk. Continue?', async () => {
              const e = await p.disableProtection();
              new Notice(e || 'Protection disabled. Vault Lock now does nothing, as if it were not installed; you can set it up again in its settings or uninstall it.', 12000);
              this.display();
            }).open()
          )
        );
      }
      if (repoSet) {
        this.row(
          c,
          'Delete the repository and the settings',
          `⚠️ Deletes the repository ${g.owner}/${g.repo} from GitHub with all its content and history, and leaves the plugin as if freshly installed ` +
            '(user, repository, token, password…). Your notes stay on this device, unencrypted. It cannot be undone: use with caution. ' +
            'The token needs the "Administration: Read and write" permission.'
        ).addButton((b) =>
          b.setButtonText('Delete everything').setWarning().onClick(() =>
            new ConfirmModal(
              this.app,
              'Delete the repository and the settings?',
              `The repository ${g.owner}/${g.repo} will be deleted from GitHub, with all its content and history, together with the plugin settings on this device. It cannot be undone. Continue?`,
              () => new ResetGitHubModal(this.app, p, () => this.display()).open(),
              'Yes',
              'No'
            ).open()
          )
        );
      }
    }
  }
}

module.exports = VaultLockPlugin;
module.exports.default = VaultLockPlugin;
module.exports._internals = {
  yamlCreated, createdLike, createdValueTime, // 2.1.8
  encryptBytes, encryptBytesSync, decryptBuffer, isEncrypted, gitBlobSha, INIT_FILE, CFG_FILE, IDX_FILE,
  NodeFS, AdapterFS, sha256hex,
  REPO_FILE, KEY_STORE, COVER_SNIPPET, COVER_READY, COVER_CSS, VaultLockSettingTab, extractInjected, looksInjected,
  MAGIC, MAGIC2, ARGON2_DEFAULT, magicVersion, parseEncrypted, decryptParsed, pathTagOk, keyIdOf, keysFromRaw,
  newKeys, deriveKeysFor, makeV2Header, readV2Header, passwordProblem, argon2id, argon2idJs, argon2idWasm, argon2SelfTest,
  argon2Release, ARGON2_WASM_B64, derivePrivateKeys, privateHeaderOf, isPrivateParsed, headerKdf, PasswordModal,
  cipherLike, cipherLikeText, cipherStartIn, cipherStartInDoc, strictCipherBody, editAllowed, lockedEditorExtension,
  BACKUP_DIR, MANIFEST_FILE, remoteNameOf, padmeLen, ghPad, parseManifest, manifestText,
  SETTINGS_DIR, SETTINGS_INDEX, SETTINGS_TAG, SETTINGS_INDEX_TAG, settingsNameOf, settingsKindOf, safeSettingsPath,
  parseSettingsIndex, settingsIndexText, settingsCanon, settingsUnitOf, SettingsPreviewModal,
  obsidianAtLeast, sizeText,
  manifestPlain, readManifestPlain, isZippedList, canDeflate, canInflate, LIST_FORMAT_ZIP, LIST_MAX,
  zlibDeflate, zlibInflate, setForceZStreams: (v) => { FORCE_ZSTREAMS = !!v; },
  withoutFields, onlyFieldsDiffer, conflictFreeSet, CONFLICT_FREE_DEFAULT, merge3, mergeNote, lcsMatch, fmKey, fmEnd, MERGE_MAX_EDITS,
};
