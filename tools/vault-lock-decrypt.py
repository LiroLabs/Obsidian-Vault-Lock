#!/usr/bin/env python3
"""
Vault Lock 2.0 — independent decryptor for the copy on GitHub.

Decrypts a repository made by Vault Lock 2.0 or later (format 3, see SPEC.md; its file list in format 3 or,
since 2.1.5, 4 = compressed) without Obsidian and without the plugin. Two uses:
  - recovering your notes if the plugin ever stops working;
  - checking the format with an implementation that shares no code with the plugin (OpenSSL through the
    "cryptography" package).

Usage:
  python3 vault-lock-decrypt.py REPOSITORY OUTPUT_FOLDER [--settings]
    REPOSITORY: a folder with the repository (git clone, or "Code → Download ZIP" unzipped) or that ZIP.
    OUTPUT_FOLDER: where the notes are written (it must not exist yet, or be empty).
    --settings: also decrypts the copy of Obsidian's settings (Vault Lock 2.1, folder settings/) into
      OUTPUT_FOLDER/.obsidian, so the output opens in Obsidian with your plugins, themes and options.
  The password is asked without showing it (or read from the variable named by --password-env).

Needs Python 3.8+ and the "cryptography" package, version 44 or later (pip install cryptography).
Every file is checked: its name on GitHub, its exact copy (the sha in the file list), the authentication
of its encryption and its path. Files that do not pass are reported and not written.
"""
import argparse
import base64
import getpass
import hashlib
import hmac
import json
import os
import sys
import zipfile
import zlib

try:
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    from cryptography.hazmat.primitives.kdf.argon2 import Argon2id
    from cryptography.hazmat.primitives.kdf.hkdf import HKDF
except ImportError:
    sys.exit('This tool needs the "cryptography" package, version 44 or later: pip install --upgrade cryptography')

MAGIC2 = b'%%VAULT-LOCK v2%%'
MANIFEST = '.vaultlock-manifest'
PRIVATE_AD = b'vault-lock:private-folders'
NAMES_INFO = b'vault-lock 2.0 file names'
SETTINGS_INDEX = 'settings/index'  # 2.1: copy of Obsidian's settings (SPEC.md, section 8)
SETTINGS_TAG = '/settings/'
SETTINGS_INDEX_TAG = '/settings'
KDF_VAULT, KDF_PRIVATE = 2, 3


class Bad(Exception):
    pass


def parse_container(buf):
    """%%VAULT-LOCK v2%% + base64(header 24 | iv 12 | tag 16 | ciphertext); whitespace is ignored."""
    nl = buf.find(b'\n')
    if nl < 0 or buf[:nl].rstrip(b'\r') != MAGIC2:
        raise Bad('not a Vault Lock v2 file')
    raw = base64.b64decode(b''.join(buf[nl + 1:].split()), validate=True)
    if len(raw) < 52:
        raise Bad('too short')
    hdr = raw[:24]
    if hdr[0] != 2 or hdr[1] not in (KDF_VAULT, KDF_PRIVATE):
        raise Bad('unknown header')
    return hdr, raw[24:36], raw[36:52], raw[52:]


def derive(password, hdr):
    """64 bytes from Argon2id with the parameters of the header: bytes 0-31 AES key, 32-63 HMAC key."""
    m = int.from_bytes(hdr[2:6], 'little')
    t, p, salt = hdr[6], hdr[7], hdr[8:24]
    if not (8 <= m <= 262144 and 1 <= t <= 6 and 1 <= p <= 8):  # as the plugin since 2.1.5 (it creates 64 MiB, t = 3)
        raise Bad('unsupported key parameters')
    ad = PRIVATE_AD if hdr[1] == KDF_PRIVATE else None
    return Argon2id(salt=salt, length=64, iterations=t, lanes=p, memory_cost=m, ad=ad).derive(password.encode('utf-8'))


def decrypt(key, path, buf):
    hdr, iv, tag, ct = parse_container(buf)
    plain = AESGCM(key[:32]).decrypt(iv, ct + tag, hdr)  # the header is authenticated too
    # the IV is HMAC(path, 0, content): it proves the file belongs to this path
    if hmac.new(key[32:64], path.encode('utf-8') + b'\0' + plain, hashlib.sha256).digest()[:12] != iv:
        raise Bad('belongs to another path')
    return plain


def name_of(name_key, path):
    return 'f/' + hmac.new(name_key, path.encode('utf-8'), hashlib.sha256).hexdigest()[:40]


def settings_name_of(name_key, rel):
    return 'settings/' + hmac.new(name_key, (SETTINGS_TAG + rel).encode('utf-8'), hashlib.sha256).hexdigest()[:40]


LIST_ZMARK = b'\0VLZ'          # 2.1.5: file list compressed with zlib (format 4)
LIST_MAX = 64 * 1024 * 1024    # larger once decompressed: refused


def read_list(plain, name_key):
    """The file list (format 3, or 4 = compressed without the names), as format 3: {'v': 3, 'f': {name: entry}}."""
    if not plain.startswith(LIST_ZMARK):
        return json.loads(plain)
    d = zlib.decompressobj()
    data = d.decompress(plain[len(LIST_ZMARK):], LIST_MAX)
    if d.unconsumed_tail or not d.eof:
        raise Bad('file list too large or damaged')
    j = json.loads(data)
    if j.get('v') != 4 or not isinstance(j.get('f'), list):
        raise Bad('unknown file list')
    f = {}
    for e in j['f']:
        n = name_of(name_key, e[0])  # format 4 does not store the names: they come from the paths
        if n in f:
            raise Bad('a file appears twice in the file list')
        f[n] = e
    return {'v': 3, 'repo': j.get('repo'), 'seq': j.get('seq'), 'cfg': j.get('cfg'), 'f': f}


def git_sha(data):
    return hashlib.sha1(b'blob %d\0' % len(data) + data).hexdigest()


def open_repository(src):
    """Returns read(relative_path) -> bytes or None, for a folder or a ZIP (with or without a top folder)."""
    if os.path.isdir(src):
        base = src
        if not os.path.exists(os.path.join(base, MANIFEST)):
            subs = [d for d in os.listdir(base) if os.path.exists(os.path.join(base, d, MANIFEST))
                    or os.path.exists(os.path.join(base, d, *SETTINGS_INDEX.split('/')))]
            if len(subs) == 1:
                base = os.path.join(base, subs[0])

        def read(rel):
            p = os.path.join(base, *rel.split('/'))
            return open(p, 'rb').read() if os.path.isfile(p) else None
        return read
    z = zipfile.ZipFile(src)
    names = z.namelist()
    prefix = ''
    if MANIFEST not in names and SETTINGS_INDEX not in names:
        cand = [n[:-len(MANIFEST)] for n in names if n.endswith('/' + MANIFEST)]
        cand = cand or [n[:-len(SETTINGS_INDEX)] for n in names if n.endswith('/' + SETTINGS_INDEX)]
        if len(cand) == 1:
            prefix = cand[0]

    def read(rel):
        try:
            return z.read(prefix + rel)
        except KeyError:
            return None
    return read


def safe_output_path(out_dir, path):
    segs = path.split('/')
    if path.startswith('/') or '\\' in path or ':' in path or any(s in ('', '.', '..') for s in segs):
        raise Bad('unsafe path')
    return os.path.join(out_dir, *segs)


def main():
    ap = argparse.ArgumentParser(description='Decrypts a Vault Lock 2.0 repository (see SPEC.md).')
    ap.add_argument('repository')
    ap.add_argument('output')
    ap.add_argument('--password-env', help='read the password from this environment variable instead of asking')
    ap.add_argument('--settings', action='store_true', help="also decrypt the copy of Obsidian's settings into OUTPUT/.obsidian")
    a = ap.parse_args()
    read = open_repository(a.repository)
    mbuf = read(MANIFEST)
    sbuf = read(SETTINGS_INDEX) if a.settings else None
    if mbuf is None and sbuf is None:
        sys.exit(f'No {MANIFEST} in {a.repository}: it is not a Vault Lock 2.0 repository.')
    if os.path.exists(a.output) and os.listdir(a.output):
        sys.exit(f'{a.output} is not empty.')
    password = os.environ.get(a.password_env, '') if a.password_env else getpass.getpass('Vault password: ')

    mhdr = parse_container(mbuf if mbuf is not None else sbuf)[0]
    print('Deriving the key (Argon2id)…', file=sys.stderr)
    vkey = derive(password, mhdr)
    manifest = {'v': 3, 'f': {}}
    name_key = HKDF(algorithm=hashes.SHA256(), length=32, salt=None, info=NAMES_INFO).derive(vkey)
    if mbuf is not None:
        try:
            plain = decrypt(vkey, MANIFEST, mbuf)
        except Exception:
            sys.exit('Wrong password, or the file list was modified.')
        try:
            manifest = read_list(plain, name_key)
        except Exception:
            sys.exit('The file list could not be read (damaged, or a format this tool does not know).')
    if manifest.get('v') != 3:
        sys.exit('Unknown repository format.')
    pkey = None
    ok, bad = 0, []
    for name, e in sorted(manifest['f'].items(), key=lambda kv: kv[1][0]):
        path, sha = e[0], e[1]
        try:
            if name_of(name_key, path) != name:
                raise Bad('its name does not match its path')
            buf = read(name)
            if buf is None:
                raise Bad('missing in the repository')
            if git_sha(buf) != sha:
                raise Bad('not the copy the file list pins (changed on GitHub)')
            hdr = parse_container(buf)[0]
            if hdr[1] == KDF_PRIVATE:
                if pkey is None:
                    pkey = derive(password, hdr)
                key = pkey
            else:
                if hdr != mhdr:
                    raise Bad('encrypted with another key')
                key = vkey
            plain = decrypt(key, path, buf)
            out = safe_output_path(a.output, path)
            os.makedirs(os.path.dirname(out), exist_ok=True)
            with open(out, 'wb') as f:
                f.write(plain)
            if len(e) >= 3 and isinstance(e[2], (int, float)) and e[2] > 0:
                os.utime(out, (e[2] / 1000, e[2] / 1000))  # real modification date
            ok += 1
        except Exception as x:  # noqa: BLE001 - reported per file
            bad.append(f'{path}: {x}')
    if mbuf is not None:
        print(f'{ok} file(s) decrypted into {a.output}.')
    if a.settings:
        bad += decrypt_settings(read, sbuf, mhdr, vkey, name_key, os.path.join(a.output, '.obsidian'))
    if bad:
        print(f'{len(bad)} file(s) NOT written:')
        for b in bad:
            print('  - ' + b)
        sys.exit(1)


def decrypt_settings(read, sbuf, vhdr, vkey, name_key, out_dir):
    """The copy of Obsidian's settings (settings/index and settings/<name>), written into out_dir."""
    if sbuf is None:
        print('No copy of Obsidian settings in the repository.')
        return []
    try:
        if parse_container(sbuf)[0] != vhdr:
            raise Bad('encrypted with another key')
        index = json.loads(decrypt(vkey, SETTINGS_INDEX_TAG, sbuf))
        if index.get('v') != 1:
            raise Bad('unknown format')
    except Exception as x:  # noqa: BLE001
        return [f'{SETTINGS_INDEX}: the settings list could not be read ({x or "wrong password, or modified"})']
    ok, bad = 0, []
    for name, e in sorted(index['f'].items(), key=lambda kv: kv[1][0]):
        rel, sha = e[0], e[1]
        try:
            if settings_name_of(name_key, rel) != name:
                raise Bad('its name does not match its path')
            buf = read(name)
            if buf is None:
                raise Bad('missing in the repository')
            if git_sha(buf) != sha:
                raise Bad('not the copy the list pins (changed on GitHub)')
            if parse_container(buf)[0] != vhdr:
                raise Bad('encrypted with another key')
            plain = decrypt(vkey, SETTINGS_TAG + rel, buf)
            out = safe_output_path(out_dir, rel)
            os.makedirs(os.path.dirname(out), exist_ok=True)
            with open(out, 'wb') as f:
                f.write(plain)
            ok += 1
        except Exception as x:  # noqa: BLE001 - reported per file
            bad.append(f'settings: {rel}: {x}')
    who = index.get('name') or 'a device'
    print(f'{ok} settings file(s) decrypted into {out_dir} (uploaded from {who}).')
    return bad


if __name__ == '__main__':
    main()
