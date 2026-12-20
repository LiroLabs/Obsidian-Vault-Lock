# Vault Lock 2.x — format specification

This document describes every format Vault Lock writes, precisely enough to decrypt a vault without the plugin.
`tools/vault-lock-decrypt.py` implements it independently (Python and OpenSSL, through the `cryptography` package), and
the plugin's tests check that it reads exactly what the plugin uploads.

All cryptography uses standard primitives: Argon2id (RFC 9106), AES-256-GCM, HMAC-SHA256 and HKDF-SHA256 (RFC 5869).
AES, HMAC and HKDF come from the platform (Web Crypto). Argon2id is not available in Web Crypto or on iOS, so the plugin
carries an implementation (section 7).

## 1. Keys

**Password → key.** Argon2id, version 0x13, with the parameters stored in a 24-byte header:

| bytes | content |
|---|---|
| 0 | format version: `2` |
| 1 | key: `2` = vault key, `3` = private-folders key |
| 2–5 | m, memory in KiB, little-endian (default 65536 = 64 MiB) |
| 6 | t, passes (default 3) |
| 7 | p, lanes (default 1) |
| 8–23 | salt, 16 random bytes (one per vault) |

Argon2id output: 64 bytes. **Bytes 0–31** are the AES-256-GCM key; **bytes 32–63** are the HMAC-SHA256 key used to
derive IVs. Password: its UTF-8 bytes, not normalized.

Readers refuse a header with m above 262144 (256 MiB), t above 6 or p above 8 (since 2.1.5; before, 1 GiB and 10
passes): a header altered on GitHub cannot make a phone derive a key with too much memory. Vault Lock creates every
key with the defaults.

**Private folders** use a second key from the same password and salt: header byte 1 = `3`, and Argon2id associated
data `ad` = the ASCII text `vault-lock:private-folders`. It is never remembered on any device.

**Name key** (GitHub, section 4): HKDF-SHA256 with IKM = the 64 bytes of the vault key, empty salt, info =
`vault-lock 2.0 file names`, 32 bytes of output, used as an HMAC-SHA256 key.

## 2. Encrypted file (container v2)

Text, as stored on disk and on GitHub:

```
%%VAULT-LOCK v2%%\n
base64( header[24] | iv[12] | tag[16] | ciphertext )   (wrapped at 76 characters per line, then \n)
```

Readers ignore all whitespace after the first line (GitHub copies are padded with line breaks, section 4.2).

- **Encryption**: AES-256-GCM, key = bytes 0–31, IV = `iv`, additional authenticated data = the 24-byte header (so
  the KDF parameters and salt cannot be changed without breaking authentication).
- **IV**: `HMAC-SHA256(bytes 32–63, UTF-8(path) | 0x00 | plaintext)`, first 12 bytes. `path` is the file's path inside
  the vault, with `/` separators.

The IV is synthetic (derived from the path and the content), in the style of SIV: the same file always produces the
same bytes, so an unchanged file is never uploaded again, and a file moved or swapped for another is detected (after
decrypting, the IV recomputed from the expected path must match). Different contents never share an IV except with
probability about 2⁻⁹⁶ per pair. AES and HMAC use separate keys. AES-GCM-SIV (RFC 8452) would be the standardized
equivalent, but it is not available in Web Crypto, and writing it by hand would add hand-made cryptography.

Format `v1` (`%%VAULT-LOCK v1%%`, PBKDF2, before 1.11) is recognized and never decrypted by 2.0.

The **verifier** in the plugin settings is a container of the text `VAULT-LOCK-OK` for path `__verifier__`.

## 3. On the device

- Notes are plain `.md` files unless *Local encryption* is on; then the listed folders (or the whole vault) are
  containers while the vault is locked, and plain while it is open. Private folders stay containers until opened.
- `.vaultlock-backup/` (local backup, never synced): the last container of each note encrypted on this device.
- `.vaultlock-config` (synced like a note): container with the GitHub settings and token.
- Obsidian's `.trash/` is never synced and never decrypted. Notes deleted on another device go there on mobile, and to
  the system trash on the computer.
- **Trash (2.0.4):** before the plugin removes a file (folder rules, deleted on another device, identical conflict
  copies), a plain file is rewritten in place as a container (the vault key, or the private key for a private
  folder; date kept), then sent to the trash or deleted. Containers are left as they are. Deletions made in Obsidian
  are not touched. A container that reappears in the vault while it is open (restored from the trash) is decrypted if
  one of the keys in memory opens it.

**Remembered key** (option, per device), in Obsidian's local storage under `vault-lock-remembered-key`:
`{ v: 2, salt, hdr, raw, prot }`, where `raw` is the 64-byte vault key, protected according to `prot`:

- `os` (computer): encrypted with Electron `safeStorage` (Windows DPAPI, macOS Keychain). Not used on Linux without a
  keyring.
- `idb` (mobile): `iv[12] | AES-256-GCM(wrap key, iv, aad = "vault-lock remembered key", raw)`. The wrap key is a
  non-extractable Web Crypto key in IndexedDB (database `vault-lock-crypt-keys`, store `keys`, key
  `wrap:<app id>`). On iPhone/iPad, WebKit stores such keys encrypted with an app key that the system keeps in its
  keychain (not synced). Forgetting the password deletes the wrap key.
- `none`: stored as it is (only if neither is available).

## 4. GitHub repository (format 3, Vault Lock 2.0)

### 4.1 Layout

```
.vaultlock-manifest       the file list (encrypted, section 4.3)
f/<name>                  every file of the vault, as a padded container
.vault-lock-init          only in a new repository until the first sync (plain text, no information)
settings/                 2.1: a copy of Obsidian's settings, with a file list of its own (section 8)
```

`<name>` = the first 20 bytes, in lowercase hex (40 characters), of `HMAC-SHA256(name key, UTF-8(path))`. GitHub sees
no folder or note names: only opaque names, all in one folder.

### 4.2 Padding

Every container on GitHub (files and the file list) is padded with `\n` up to a Padmé length (Nikitin et al.,
*Reducing Metadata Leakage from Encrypted Files and Communication with PURBs*, 2019). For the container without its
trailing whitespace plus one `\n`, of length L: E = ⌊log₂ L⌋, S = ⌊log₂ E⌋ + 1, unit = 2^max(0, E − S), padded length =
⌈L / unit⌉ · unit. At most 12 % larger; sizes fall into a few buckets.

### 4.3 File list

A container (section 2) for the path `.vaultlock-manifest`, made with the vault key, of this JSON:

```json
{
  "v": 3,
  "repo": "32 hex characters: random id of this repository's history",
  "seq": 42,
  "cfg": { "t": 1730000000000, "privateFolders": ["Personal/Health"], "devices": { "…": "…" } },
  "f": {
    "f/<name>": ["path/of/the note.md", "<git blob sha1 of f/<name>>", 1730000000000, "<10 hex>", 1700000000000]
  }
}
```

Each entry: path, git blob SHA-1 of the exact (padded) copy on GitHub, and optionally the real modification date
(ms), the first 10 characters of that same SHA (the date belongs to that content) and the creation date (ms). `cfg`
holds the repository settings: private folders and the devices table with their folder rules.

**`by` (Vault Lock 2.1.7, optional).** `{ "d": "<device id in cfg.devices, or empty>", "t": <ms> }`: the device that
wrote this list and when. It only feeds the status bar ("GitHub: today 08:30 · Work PC"); it is inside the encrypted
list, so GitHub sees nothing. Lists written before 2.1.7 have none, and those versions ignore it when reading. In
format 4 it sits next to `cfg` the same way.

**Compressed list (list format 4, Vault Lock 2.1.5).** The same container and path, but its plaintext is the
4 bytes `00 56 4C 5A` ("\0VLZ") followed by zlib data (RFC 1950) of this JSON:

```json
{ "v": 4, "repo": "…", "seq": 43, "cfg": { "…": "…" },
  "f": [ ["path/of/the note.md", "<git blob sha1>", 1730000000000, "<10 hex>", 1700000000000], ["other.md", "<sha1>"] ] }
```

The entries are the same, sorted by path, without the names: a reader computes each name from its path (section
1, the HMAC it already checks in rule 2 below), and two entries with the same path are an error. A plaintext that
does not start with those 4 bytes is format 3 (JSON never starts with a NUL). Readers refuse a list larger than
64 MiB once decompressed. On GitHub it takes about 70 % less, and a new list is written with every commit.
Compressing before encrypting costs nothing in security here: the list is authenticated and only your devices
write it; an attack of the CRIME kind would need someone who reads the private repository to get many names of
their choosing into the list and compare its sizes, which the padding (4.2) also blurs.

Format 4 is written only when every active device in the table (`cfg.devices`) has `reads` ≥ 4: each device on
2.1.5 or later that can decompress (Node's zlib on computers, `DecompressionStream` on phones) sets its own
`reads` to 4 (with its time `readsT`, like the other fields of the table). Versions before 2.1.5 neither write
that field nor read format 4, so while any of them is in the table the list stays in format 3. A device forgotten
in the table ("Forget") does not count.

### 4.4 Rules when reading the repository

1. The file list must decrypt and authenticate with the vault key, and belong to its path; otherwise nothing is
   synced. If only its header was changed, that is reported as a modification, not as another password.
2. Every entry's name must be the HMAC of its path.
3. Files are always downloaded by the SHA the list gives, never by what the tree says, and every container must
   authenticate and belong to its path. A tree entry that differs from the list (changed, deleted or added on GitHub)
   is reported, never applied, and put back as the list says in the next commit. Since 2.1, `settings/index` and
   the entries `settings/<name>` are not part of this check: they belong to the settings copy (section 8), which
   the vault sync leaves as it is. Vault Lock 2.0.x does not know them and removes them as "added on GitHub".
4. `seq` goes up by one with every commit. Each device remembers the `repo`, `seq` and exact file list of its last
   sync: a smaller `seq`, or the same `seq` with another list, means the repository was taken back, and the sync
   stops until the user chooses "Restart sync". Another `repo` (repository replaced or emptied) syncs like the first
   time: nothing is deleted on either side.
5. Each commit is created on top of the branch head read at the start and the branch is updated with `force: false`,
   so two devices never overwrite each other.

### 4.5 What GitHub can still see

The number of files, their approximate sizes (padded), when you sync and which files change together, the
repository's name, the account and the commit messages (by default only a date). A public repository is refused,
because anyone could download the encrypted copy and try passwords on it.

### 4.6 Repositories of Vault Lock 1.x

They store each file under its real path, with `.vaultlock-mtimes` (dates) and `.vaultlock-repo` (settings). 2.0 does
not sync with them; it copies them once into a new, empty repository (every container is copied as it is, also the
ones not on that device, then padded and renamed), and never writes to the old one.

## 5. What is not protected

- While the vault is open, decrypted notes are on the disk; with *Local encryption* off they always are. Anything that
  reads the disk (malware, backups, indexing, OneDrive or other sync clients) sees them. Overwritten files may leave
  traces on SSDs: only full-disk encryption (BitLocker, FileVault) covers that.
- Obsidian's *File recovery* keeps complete copies of notes outside the vault (7 days by default).
- A remembered key is as safe as the device and its user account.
- Anyone with your password and a copy of the repository can decrypt it: the password is the only secret. A
  passphrase of several random words makes guessing it impractical.

## 6. Versions of this format

| plugin | repository format | file format |
|---|---|---|
| 1.11–1.15 | real paths, `.vaultlock-mtimes`, `.vaultlock-repo` | container v2 |
| 2.0 | 3 (this document) | container v2, padded on GitHub |
| 2.1 | 3, plus the settings copy (section 8, format 1) | container v2, padded on GitHub |
| 2.1.5 | 3, file list in format 3 or 4 (compressed, section 4.3) | container v2, padded on GitHub |
| 2.1.7 | same as 2.1.5, plus the optional `by` in the file list (section 4.3) | container v2, padded on GitHub |

## 7. Argon2id implementations

- **WebAssembly**, built from `argon2/argon2id.c` with `argon2/build.sh` (clang 18.1.3, `--target=wasm32 -mcpu=mvp`).
  Rebuilding gives byte-identical output: compare `argon2/argon2id.wasm.b64` with `ARGON2_WASM_B64` in `main.js`. The
  plugin refuses the module if it imports anything, so it can only compute.
- **JavaScript** (`argon2idJs` in `main.js`): fallback when WebAssembly is not available; about 15 times slower.
- Both are checked against the RFC 9106 test vector before their first use on each device. The tests also compare
  both with OpenSSL on random inputs, including the vault parameters (64 MiB, 3 passes).

## 8. Copy of Obsidian's settings (2.1)

Optional, and only when the user asks ("Upload settings", "Download settings"): a copy of the files of Obsidian's
config folder (`.obsidian` by default; paths are relative to it) in the folder `settings/` of the same branch.

### 8.1 Layout and names

```
settings/index            its file list (encrypted, 8.2)
settings/<name>           every settings file, as a padded container (sections 2 and 4.2)
```

Each settings file is treated like a note whose path is **`/settings/` + its path inside the config folder**
(for example `/settings/plugins/dataview/data.json`):

- `<name>` = the first 20 bytes, in lowercase hex, of `HMAC-SHA256(name key, UTF-8("/settings/" + path))`, with the
  name key of section 1.
- The container's IV is derived from that same path (section 2), with the vault key.

Vault paths never start with `/`, so a settings file and a note never share a name or an IV.

### 8.2 File list

A container (section 2) for the path `/settings` (no trailing slash), made with the vault key, of this JSON:

```json
{
  "v": 1,
  "seq": 7,
  "t": 1733150000000,
  "dev": "id of the device that uploaded it, from the devices table (or null)",
  "name": "its name, or the computer's name, or empty",
  "plat": "desktop | mobile",
  "f": { "settings/<name>": ["plugins/dataview/data.json", "<git blob sha1 of settings/<name>>", 1234] }
}
```

Each entry: path inside the config folder, git blob SHA-1 of the exact (padded) copy on GitHub, and the size of the
plain file. A path never contains `\`, `:`, control characters, or empty, `.` or `..` segments.

### 8.3 Rules

0. **What is copied (2.1.1):** never `.git`, `node_modules`, nor a folder named `cache`, `.cache`, `caches`, `tmp`, `temp` or
   `logs` (any case) inside `plugins/<folder>/`. A plugin folder with more than 400 such files is copied without its
   subfolders; an upload of more than 3,000 files is refused. Entries of an earlier list that these rules leave out are
   dropped from the list by the next upload.

1. **Reading:** the list must decrypt and authenticate with the vault key and belong to the path `/settings`; every
   entry's name must be the HMAC of its path. A list made with another key (password changed) is reported, and the
   next upload replaces it. Files are downloaded by the SHA the list gives; one that differs from the tree, does not
   authenticate or does not belong to its path is reported and not applied. If any file chosen for applying fails,
   nothing is written. A `seq` lower than the highest one seen on the device is shown as a warning.
2. **Uploading:** the device builds the new `settings/` folder as a tree of its own (the files GitHub already holds
   are referenced by their SHA) and puts it on top of the branch head with `force: false`, only if `settings/index`
   is still the one it read; if the branch moved because of a vault sync, it retries on top of the new head. `seq`
   goes up by one. Paths this device does not copy (parts not selected, paths left out) keep their entry from the
   previous list.
3. **Never copied:** Vault Lock's own plugin folder (its code, and `data.json` with the token and the sync history)
   and its startup cover (`snippets/vault-lock-cover.css`), on upload or download. Also left out: `.git` and
   `node_modules` folders, `.DS_Store`, `Thumbs.db`, `desktop.ini` and files over 50 MB.
4. **Applying:** nothing is deleted on the device. Files are written as they are, except three that are merged with
   the device's own: `community-plugins.json` (plugins the copy carries follow the copy, the rest keep the device's
   choice, Vault Lock stays on), `appearance.json` (snippets not in the copy keep the device's choice, and so does the
   startup cover) and `app.json` (options starting with `mobile` come only from a copy uploaded by a phone or tablet
   to a phone or tablet). Of the tab layouts, a computer only uses `workspace.json` and a phone or tablet only
   `workspace-mobile.json`.
5. **Password change:** the copy is re-encrypted with the new key in the same commit as the notes (`seq` + 1).

GitHub sees, besides section 4.5: the number of settings files, their padded sizes, and when the copy changes.
