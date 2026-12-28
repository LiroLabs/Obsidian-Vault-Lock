# Vault Lock 2.1.16 — installation and usage

*by LiroLabs*

## What's new in 2.1.16

- **A file too large for GitHub no longer stops the sync.** Until now one large video was enough to end it with "GitHub 422: Sorry, your input was too large to process", without saying which file it was. Now files over a limit (**Largest file to upload (MB)**, 25 by default, in *Sync with GitHub*) are left out before uploading, a notice names them with their size, and the rest is synced. If GitHub refuses a smaller one, only that file is skipped.
- **Leaving a file out never deletes it:** it stays on this device, and if GitHub had an earlier copy, that copy stays there, also when the file was renamed.
- Other upload errors now say which file failed.

## What's new in 2.1.15

- **A folder renamed on another device is renamed here, not downloaded again.** Until now the renamed folder came down whole and the old one went to the trash. Now the folder already on this device gets the new name, every file is checked against GitHub's copy, and only what really changed is downloaded. The notes keep their dates. A note edited here meanwhile is kept or merged under the new name, and the old folder does not come back.
- **Large syncs on the phone use much less memory.** Several big attachments at once could make iOS close Obsidian in the middle of a sync, which then started again. Big files now go one at a time.
- **An interrupted sync goes on from where it was.** What has been compared is saved every few seconds on the phone, and if a sync did not finish, the opening screen says at which step it stopped.
- Renaming or deleting a folder saves the settings once, also when it has local backup copies.

## What's new in 2.1.14

- **Renaming several big folders on one device no longer stops the others.** On the other devices it looked like a mass deletion ("… of your … synced files are missing on GitHub. For safety, nothing was deleted or synced"). Now the files that are on GitHub under the new name of their folder do not count as missing. A real mass deletion is still stopped. Install it on the other devices before syncing them.
- The notice about renamed folders is shown once, not twice.

## What's new in 2.1.13

- **Renaming a folder no longer damages `data.json`.** Renaming a folder with many notes saved the settings once per note, all at the same time and through the same temporary file. If Obsidian closed meanwhile, two saves could end up mixed ("failed to read JSON … Unexpected non-whitespace character after JSON"). Now there is one save at a time, and the ones that wait share the next one.
- **Settings recovered from the spare copy are announced.** When `data.json` cannot be read, Vault Lock uses `data.backup.json`, as before, but now it says so: that copy can be from before your last change to the folder rules. A renamed folder also updates the spare copy right away.
- **Folders renamed outside Obsidian are recognized** (in the file explorer, with Obsidian closed, or with the settings back from an older copy). If a first-level folder is gone and a new one has the same notes, it is the same folder: its rules, on every device, and its dates follow the new name, and it is not asked about as a new one. For a folder "Only on this device", the same name written differently (`1-Work`, `1_Work`) is enough, so it is not uploaded.
- **"Folders encrypted locally", "Folders not encrypted locally" and "Private folders" follow a renamed folder.** Until now they kept the old name, so the renamed folder stopped being encrypted on this device.
- **New folders are not ticked for upload** when a folder that was "Only on this device" has gone missing: the question says which one.
- **Devices table:** clicking GitHub on a folder waiting to be uploaded (⏳) lets you keep it only on this device (the click did nothing). Clicking a folder "Only on this device" that is no longer here lets you say its new name or remove the rule.
- Renaming a folder no longer loses the record of its local backup copies.

## What's new in 2.1.12

- **Questions asked from the settings can be typed in on the iPhone.** On phones and tablets Obsidian's settings are a window inside the app, and the questions were drawn outside it: Obsidian kept the focus in the settings, so the text field could not be typed in, and "Rename this device" sent the old name (it looked like "Cancel"). Now a question asked with the settings open is drawn inside them. The same applies to the other questions with a text field or checkboxes asked from the settings.

## What's new in 2.1.11

- **"Rename this device" works on the iPhone.** Opening the settings measures the storage on GitHub in the background, and on a phone that takes a few seconds. If it finished while the rename question was open, the devices table was replaced by a fresh copy and the new name went to the old one: "Rename" acted like "Cancel". Now a change to a device always goes to the current table. The same applies to the other device changes made from a question (folder rules, removing a device).

## What's new in 2.1.10

- **Syncing works with the note you have open.** Until 2.1.9, a note open in an editor did not take what came from GitHub: the file changed underneath, the editor kept the old text, and when you left the note Linter or a template saved that old text back on top. And on the sending device, what you had just typed could still be unsaved. Now every sync first saves the open notes, and afterwards each open note shows what was downloaded, without closing the tab. If you type in that note during the sync, your text is kept (the log says so) and the next sync compares it.

## What's new in 2.1.9

- **Restore dates from a copy also fixes notes that changed since the copy.** Until now a note that Linter or a template had touched (so no longer identical to the copy) was left alone, and kept the creation date of the day it arrived in the vault. Now, for a note at the same path, the creation date comes from the copy: its `created` property if it has one, otherwise the file's date in Windows. The modification date stays as it is (the content did change). Renamed and changed notes are still left alone (they cannot be matched for sure).
- **The creation date is set where you see it.** Besides Vault Lock's own record (`createdTime()` for templates): the file's creation date in Windows (Properties → Created), with Windows PowerShell, once for the whole list; and the note's `created` property, if it holds a later date (same format, only that line, modification date kept). A creation date is never moved forwards, nor past the note's own `created`. If PowerShell cannot run (blocked on a company PC, for example), the notice says so and the date stays in Vault Lock's record and the property.

## What's new in 2.1.8

- **Your most recent notes load first.** When the notes are encrypted on this device (closing Obsidian, inactivity, the 🔒 button), Vault Lock remembers the 50 notes modified most recently (the date Obsidian shows as `file.mtime`, the one a "recent" base sorts by) and the open tabs. On opening, those are decrypted first, so Obsidian reads and indexes them before the rest and you can work on them while it goes on. Notes in private folders are left out (they stay encrypted). Taken from what Obsidian already has in memory: nothing extra is read from disk.
- **Loading progress in the status bar.** On computers, the "Obsidian is loading your notes" banner is gone: the progress shows in the status bar, to the left of the last sync ("Loading notes 42 % · 1,480/3,512", then "· recent ✓" when the tabs and recent notes are ready). It disappears when Obsidian has finished. Phones keep the banner (Obsidian has no status bar there). The log records when the recent notes were ready.

## What's new in 2.1.7

- **The password screen appears right away.** Until 2.1.6, when Obsidian started, a "Vault Lock…" screen stayed for a few seconds while Obsidian loaded the vault and the other plugins, and only then asked for the password. Now the password is asked as soon as Vault Lock loads, so you type it while Obsidian finishes loading; if you are faster, "Obsidian is finishing loading…" shows until it has, and decrypting starts then. With local encryption on, the startup no longer reads notes looking for an encrypted one (the password is needed anyway). The log records how long Obsidian took to load.
- **Last sync in the status bar.** At the bottom right, next to Obsidian's word count: when GitHub last changed and from which device ("GitHub: today 08:30 · Work PC"). Hover over it for the full date and when this device last synced. It is updated with every sync of this device: changes another device makes afterwards show up after the next sync here. A device on an older version leaves no device name: the time of GitHub's last commit is shown instead. Computers only (Obsidian has no status bar on phones).
- **Tabs and side panels are back after opening the vault.** On closing with local encryption, the layout saved for the next start was replaced, while encrypting, by the layout with the tabs already closed: Obsidian opened with empty "New tab" tabs and empty sidebar views (for example a base). The layout saved when the tabs are closed is now kept until it is restored. Linked side panels (outline, backlinks) are no longer emptied when encrypting.

## What's new in 2.1.6

- **Automatic merge, as in Obsidian Sync.** If you change a note on one device and sync, and change the same note on another device before syncing there, the next sync on that device now combines both changes instead of making a "(conflict …)" copy. It compares each copy, line by line, with the last version both devices had (it is still on GitHub) and applies what each one changed. If both changed the same lines, or lines next to each other, it does not guess: your version stays and GitHub's is saved as "(conflict …)", as before. **Settings → Vault Lock → Conflicts → Conflict resolution:** *Automatically merge* (default) or *Create conflict file*. Only Markdown notes are merged; other files (canvases, PDFs…) always get a conflict copy. The sync summary says "N merged".
- **No more conflicts over the fields that Linter rewrites on each device.** If you edit a note on one device and sync before Linter runs, each device can then write its own `updated` (and `hash`) on the same text, and the next sync found two different copies: a "(conflict …)" copy whose only difference was the date. Now, when the two copies differ only in the front matter fields listed in **Settings → Vault Lock → Conflicts → Fields that never cause a conflict** (default: `updated, hash, modified, date modified`), it is not a conflict: the copy already on GitHub is kept. Any other difference, in the text or in another field such as `lastlog`, is still a conflict, as before.
- The same rule applies when you download the vault into a folder that already has the notes. **Remove identical conflict copies** now also removes the copies that differ only in those fields, and it compares encrypted copies by their content.
- In a merge, a clash between those fields (each device wrote its own `updated`) takes GitHub's lines, so editing on two devices with Linter on both still merges.
- Empty the field list, or choose *Create conflict file*, to go back to the previous behaviour. Each device has its own settings.

## What's new in 2.1.5

- **A file list about 70 % smaller.** Each sync with changes writes a new file list to GitHub, and GitHub keeps every one in the history: with some 1,250 notes it was about 300 KB per sync. Now it is compressed, and it no longer repeats the names on GitHub (each device computes them from the paths, as it already did to check them). With a list like that it goes down to about 80–90 KB, so the repository with its history grows much more slowly. What is already in the history stays as it is.
- **Turns on by itself when every device has 2.1.5.** Versions before 2.1.5 cannot read a compressed list, so each device on 2.1.5 says in the devices table that it reads it, and the list is compressed only when all of them have said so. Until then everything works as before. *Storage usage* tells you which device it is waiting for ("File list not compressed yet: … once iPhone has Vault Lock 2.1.5 or later and has synced"), and the *Vault Lock (file list)* row shows "compressed" when it is.
- Update all your devices. Once the list is compressed, a device with 2.1.4 or earlier (a new one installed with an old copy, or a forgotten one that comes back) cannot read it: it stops with "The file list on GitHub did not pass the security check" and changes nothing, neither on GitHub nor on the device. It is not an attack: update Vault Lock on that device. On an iPhone or iPad, reading the compressed list needs iOS 16.4 or later. A device that is in the table but that you no longer use keeps the list uncompressed: take it out with *Forget "…"* under *Devices connected to GitHub*.
- **Limit on the key parameters read** (item 5 of the security review): a key header that asks for more than 256 MiB of memory or more than 6 passes is refused, so a repository altered on GitHub cannot freeze Obsidian on the iPhone while deriving the key. Vault Lock creates every key with 64 MiB and 3 passes, so nothing changes for your files.
- `tools/vault-lock-decrypt.py` reads both lists (and applies the same limit), and `SPEC.md` describes the new list (section 4.3).

## What's new in 2.1.4

- **Storage usage**, in *Settings → Vault Lock*, right under *Status*: what your repository takes on GitHub now, in total and by first-level folder (plus the copy of Obsidian's settings and Vault Lock's file list), and the whole repository with its history, as GitHub reports it. The sizes are those of the encrypted files as GitHub stores them: about a third more than the notes themselves, because the encrypted text is stored as base64 and padded. It is measured when you open the settings after a sync (or after a day) and with **Refresh**; it only reads from GitHub, and it needs the vault unlocked (the names on GitHub are hidden).
- **Fix: the devices table after "Download vault from GitHub".** The download did not keep which folders are on GitHub, so until the next sync the table showed only the folders of some rule (for example a folder that another device does not want). Now the download keeps them, and a device downloaded with an earlier version is fixed when 2.1.4 loads.
- **No more ✓ under GitHub for folders that are not on GitHub** (for example a folder deleted everywhere that is still in an old *Not on this device* rule): the GitHub column shows —, and the cells of the devices with nothing to sync are empty. Clicking the — of the device that has the rule removes it, and the row goes away.
- **"Open another vault" on the lock screen** (computer): opens Obsidian's vault manager, so you can open another vault without unlocking this one and without closing Obsidian. The vault you pick opens in a window of its own; this one stays locked in its window (*Close Obsidian* closes it). With Obsidian before 1.11.7 it uses Obsidian's own "Open another vault" command.

## What's new in 2.1.3

- The plugin is now signed **by LiroLabs**.

## What's new in 2.1.2

- **Quick access when opening.** On phones and tablets (or on every device, or never: Settings → Vault Lock → Automatic sync → "Quick access when opening"), opening Obsidian shows two buttons before syncing: **⚡ Quick access** opens the notes at once and syncs with GitHub in the background some minutes later ("Sync after quick access", 10 by default, as soon as you have not touched anything for 20 seconds); **🔄 Sync and access** syncs first, as before.
- **Folders emptied on another device are removed.** Git keeps files, not folders: when you moved every note out of a folder on one device, the other devices received the moved notes but kept the empty folder. Now a sync that deletes files also removes the folders they leave empty. For the empty folders left by earlier versions, use the command **"Vault Lock: Remove empty folders"** (it lists them before removing anything).

## What's new in 2.1.1 (fixes)

- **Plugin caches are no longer copied with the settings.** Folders named `cache`, `.cache`, `caches`, `tmp`, `temp` or `logs` inside a plugin's folder are left out (Text Extractor keeps one file per image there: 2.1.0 uploaded more than 20,000 of them). A plugin folder with more than 400 files is copied without its subfolders, and an upload of more than 3,000 files is refused. The next upload removes from GitHub the files that 2.1.0 uploaded and that are no longer copied.
- **The buttons in the left bar come back** when the settings could not be read at startup: they are added again when the vault is unlocked.
- **`data.json` can no longer be left empty.** It is written to a copy first and then put in place, and a spare copy (`data.backup.json`) is used if it cannot be read.
- **The sync lists the repository folder by folder** instead of all at once, leaving out `settings/` (GitHub answered "500" with a very large settings copy).

## What's new in 2.1.0
- **Obsidian settings between devices.** A new section in *Settings → Vault Lock* copies Obsidian's own settings (the `.obsidian` folder) through your GitHub repository, so a new or second device can be set up exactly like the first one: general options, hotkeys, core plugins and their settings (daily notes, templates, graph, bookmarks, saved workspaces, property types…), community plugins with their code and their settings, themes and CSS snippets, and, if you want, the tab layout. See *Obsidian settings between devices* below.
- **Encrypted like your notes,** in a folder of its own, `settings/`, with opaque names and an encrypted file list. GitHub sees no plugin or file names, and the API keys that some plugins keep in their settings stay encrypted.
- **Only when you ask.** *Upload* on the device whose settings you want to copy, *Download* on the other one: you see what would change (plugin by plugin, with versions), untick what you do not want, and Obsidian reloads to load the new settings. Nothing is deleted on the device. A message tells you, after a sync, when another device has uploaded new settings.
- **⚠️ Update Vault Lock to 2.1.0 on all your devices before uploading settings.** Version 2.0.x does not know the `settings/` folder: when it syncs, it removes it from GitHub and warns about files "added on GitHub". Nothing else is affected (your notes are not touched); after updating, upload the settings again.
- The independent decryptor also decrypts the settings copy: `python3 vault-lock-decrypt.py the-zip-or-folder output-folder --settings` writes it into `output-folder/.obsidian`.

## What's new in 2.0.5
- **Fix: "A JavaScript error occurred in the main process … reading 'origin'" when choosing "Close now".** The quick close released the window immediately, while Obsidian still had work pending (saving the layout of the tabs that had just been closed), and Obsidian's main process failed when that work arrived from a window that no longer existed. Now Vault Lock saves the layout first and the window closes at least 1.5 s after the closing work began ("Closing…"). Your notes were never affected: they are saved before the window closes.

## What's new in 2.0.4
- **What the plugin removes goes to the trash encrypted.** Before Vault Lock sends a file to the Windows Recycle Bin or to Obsidian's `.trash`, it encrypts it where it is. This covers the plugin's own removals: folder rules (*Not on this device*, *Only on this device*), files deleted on another device, and identical conflict copies (these are overwritten encrypted and then deleted). Once the trash is emptied, a recovery program only finds those files encrypted. Names and folders stay visible, as in the vault.
- **What you delete in Obsidian is left to Obsidian:** Vault Lock does not change how Obsidian deletes (2.0.3 did; 2.0.4 no longer does).
- **Restoring works as before.** A file restored from the trash while the vault is open is decrypted at once. With the vault closed, Vault Lock asks for the password when opening and decrypts it.
- What is in Obsidian's `.trash` folder is not decrypted when the vault opens, and it never makes Vault Lock ask for the password.
- **Limits:** with the vault locked, a file outside local encryption cannot be encrypted (there is no key): it goes to the trash as it is, and the log says so. After a password change, files already in the trash still need the old password. The disk can still keep pieces of the unencrypted version written before (see *What Vault Lock protects*).

## What's new in 2.0.2
- **The loading banner is now right from the start.** Obsidian already reads files while Vault Lock is still decrypting them; those count too, so the banner starts where Obsidian really is (and does not appear if Obsidian has already finished). It also stays until the tabs you had open are back ("Restoring your tabs…").
- **To update, replace only `main.js`, `manifest.json` and `styles.css`.** Do not delete `data.json`: it holds this device's settings, and without it local encryption is turned off (see *Updating to a new version*).

## What's new in 2.0.1
- **Progress while Obsidian loads your notes.** After decrypting thousands of notes, Obsidian takes a while to read and index them again, and tabs and lists stay empty meanwhile. A small banner at the top now shows how far it has got (for example "62 %, 2,170 of 3,500 files") and goes away by itself when it has finished. It never blocks anything. It only appears from 200 decrypted files.
- The log (`close-log.txt` in the plugin folder) records how long decrypting, restoring the tabs and Obsidian's loading took.

## What's new in 2.0 (security)
- **GitHub no longer sees the names of your notes and folders.** Each file is stored as `f/` plus an opaque name (an HMAC of its path with a key derived from your password), all in one folder. Their sizes are rounded up to a few sizes (padding), so a size says little about a note.
- **An encrypted file list protects the whole repository.** It holds the paths, the real dates and the repository settings, and it pins the exact copy of every file. If someone with write access to your repository takes a note back to an older version, deletes it, adds files, or takes the whole repository back to an earlier state, Vault Lock detects it, applies nothing and tells you. A version number that only goes up catches the last case.
- **Two-step verification (2FA) is gone.** A code from an app can only guard Obsidian's unlock screen: anyone with your password and a copy of the repository decrypts it with their own program, without any code. A long passphrase of random words is what protects the copy on GitHub.
- **Remembered password on the iPhone, better protected.** The key is no longer stored as plain text: it is encrypted with a key that cannot be exported, which the iPhone keeps in its keychain. Keys remembered by 1.x are protected this way the first time the vault opens.
- **Notes deleted on another device go to Obsidian's trash (`.trash`) on the iPhone,** instead of being deleted for good. `.trash` is never synced. Folders removed from a device by a rule are still deleted there (they stay on GitHub).
- **Warnings about copies Vault Lock does not control:** if the vault is inside OneDrive (or Dropbox, Google Drive, iCloud Drive), and if Obsidian's *File recovery* keeps copies of notes you encrypt on this device.
- **Argon2 built from its source code,** included in `argon2/` with the command that builds it (rebuilding gives exactly the same bytes). The plugin checks that it can only compute (no access to anything else) and the tests compare it with OpenSSL.
- **Specification and independent decryptor:** `SPEC.md` describes every format, and `tools/vault-lock-decrypt.py` decrypts the GitHub copy without Obsidian (see *Recovering your notes without Obsidian*).
- **Less code:** removed 2FA, the PBKDF2 format (before 1.11), the import from the old plugin id and the settings migrations of earlier versions. Errors that were silently ignored in encryption and sync now go to the close log.

## Moving to 2.0 (once)
2.0 does not sync with a repository of 1.x, because that format shows the names. It copies it to a new one:
1. With 1.15.6, sync one last time (🔄).
2. On GitHub, create a new **private, empty** repository (do not add a README).
3. Edit your token (Settings → Developer settings → Fine-grained tokens → your token → Repository access) so it has access to **both** repositories.
4. Install 2.0 (close Obsidian, copy the files, open it). In *Settings → Vault Lock → Sync with GitHub → Repository*, type the new name and sync.
5. Vault Lock copies everything to the new repository with the names hidden, **also the folders that are not on this device** (they are taken from the old repository). It tells you when it is done.
6. Check it (for example, download it on another device, or with `tools/vault-lock-decrypt.py`), then **delete the old repository on GitHub**: its history still shows the old names.

Every device must run 2.0: 1.x cannot read the new format.

## What's new in 1.15.6 (safety)
- **A device no longer forgets which one it is.** Before, if its copy of the devices table did not include it when the plugin loaded (for example, after updating it with Obsidian open), it dropped its own id and asked for its name again; named again, it could take its own rules for another device's. Now it keeps the id (also saved in Obsidian's storage for this vault) and recognizes itself from GitHub's table without asking.
- If it does have to ask, the name screen points out the device whose *Only on this device* folders are here ("This looks like…") and highlights it.

## Updating Vault Lock
Close Obsidian, copy the contents of the zip's `vault-lock-crypt` folder over the old files in `.obsidian/plugins/vault-lock-crypt`, and open Obsidian again. Only `main.js`, `manifest.json` and `styles.css` are needed to run it; `SPEC.md`, `tools/` and `argon2/` are documentation and tools. Do not delete that folder: `data.json`, inside it, holds this device's settings.

## What's new in 1.15.5 (safety)
- A folder marked *Only on this device* is deleted from GitHub only by a device that actually has that folder. If the device does not have it (for example, because it is not really the device that set the rule), nothing is deleted and the close log says so.
- The close log records which device this is (name and the start of its id) every time it changes, and when it is named.

## What's new in 1.15.4 (safety)
- **Folders that are only on another device are no longer removed automatically.** The device asks first ("Folders now only on another device": ticked = to the trash, unticked = kept here, not synced). A device without a name never asks or removes anything: it may be that very device.
- **A rule never removes anything inside this device's own "Only on this device" folders.**
- After moving a folder's notes to the trash, only **empty** folders are removed. Before, the folder was deleted with whatever was left in it.
- A question replaced by another one (for example, hidden behind the settings window) counts as cancelled, and *Not on this device* is only added when you confirm it.
- This device's identity is also kept in Obsidian's storage for this vault: if the plugin's settings are lost (for example, by replacing the plugin folder), the device is recognized again at the next sync, before any rule is applied.
- New folders can be clicked in the table right after the first sync.
- Every removal made by a rule is written to the close log (Close Obsidian → Close log), with the folder and the reason.

## What's new in 1.15.3
- When the settings open in a window of their own (Obsidian 1.15), Vault Lock's questions started from them (clicking the devices table, naming or renaming this device, syncing) appear in that window. Before, they were drawn in the main window, hidden behind it. *Download vault from GitHub* closes the settings first, because its screen is in the main window.

## What's new in 1.15.2
- The folder lists on Vault Lock's screens (new folders, folders on this device, remove from this device) show each box right next to its folder, and on the right what will happen to it ("Upload to GitHub" / "Only on this device", and so on), which changes as you tick or untick it.

## What's new in 1.15.1
- **Name this device** works before GitHub is connected: the name stays on this device and joins the devices table on the first sync (the screen tells you what is missing). With GitHub connected, it first reads the table without syncing, so you can pick this device if it was already there. Before, the button did nothing in that case.

## What's new in 1.15
- **Folding sections.** Click a section's title (Password, Local encryption, Sync with GitHub…) to fold or unfold it; folded, it shows a one-line summary. Each device remembers which ones you left open. Turning a section on unfolds it; *Danger zone* always starts folded.
- **Devices connected to GitHub** (in *Sync with GitHub*). GitHub is the central copy of everything, and **one table, kept encrypted in the repository, says which folders go to each device**. You see it, and change it, from any device:
  - Every device has a name (asked once). A new device chooses its folders **before** anything is downloaded.
  - **Not on this device:** the folder stays on GitHub and on the other devices, but not here. Any device can set it for any other; the device concerned confirms it before its copies go to the trash (first its changes are uploaded).
  - **Only on this device:** the folder is deleted from GitHub; the other devices stop syncing it and ask whether to move their copies to the trash. Only that device can set it.
  - **New folders** created on a device are not uploaded until you say so (upload, or keep only on this device).
  - A folder that is not on a device cannot be created there with the same name.
  - Renaming a folder moves its rules with it, on every device.
- *Folders excluded from sync* is gone: once the device has a name, its folders become *Not on this device* (if GitHub has them) or *Only on this device* (if not), without deleting anything.
- **Update Vault Lock on all your devices.** Older versions do not know the table: they would download and upload everything.

## What's new in 1.14
- **Settings by sections, each with its own switch:** *Password*, *Local encryption*, *Sync with GitHub*, *Close Obsidian*, *Advanced* (folded) and *Danger zone*. A section's options only show when its switch is on. "General settings" is gone.
- **GitHub is always encrypted.** *Encrypt on GitHub*, *Folders uploaded unencrypted* and *Folders uploaded encrypted* are gone: nothing is ever uploaded unencrypted. If a device had something set to go up unencrypted, those files are uploaded again, encrypted, on its next sync. Update Vault Lock on all your devices (an older version could set the repository back to unencrypted). Files that were already uploaded unencrypted stay in the repository's history: only deleting the repository removes them.
- **Private folders are a list of their own**, right below *Folders encrypted locally*: list there the folders (inside the encrypted ones) that must also be private. You can have folders that are only encrypted and others that are encrypted and private. Changing the list asks your password. Your current private folders are moved over automatically.
- **Sync after X minutes of inactivity**, with its own timer (minimum 10 minutes), independent of the encryption one: for example, sync after 10 minutes and encrypt after an hour. It only syncs if something changed. *Also sync when encrypting due to inactivity* is gone: encrypting due to inactivity always syncs first (if the sync is on and something changed), because afterwards the key is forgotten.
- **Close window with three buttons** (*Close Obsidian* section): **Save and close** (what local encryption and sync have on), **Close now** (skips both, for a quick close) and **Don't close**. With no answer within 15 s, *Save and close* applies.
- **Faster closing:** if nothing changed since the last sync, closing does not contact GitHub at all.
- **The PIN lock is gone** (🛡️ button, PIN screen, PIN settings). For notes that need more protection, use private folders.
- **Nothing to pause any more:** while no password is set, Vault Lock asks for nothing and touches nothing. Turning on *Local encryption* or *Sync with GitHub* is what starts the setup.

## What's new in 1.13
- **Local backup of encrypted notes** (on by default; *Settings → Vault Lock → Encryption*). The hidden folder `.vaultlock-backup`, inside the vault, keeps the latest copy of each note that is encrypted on this device. If an encrypted note gets damaged (for example, edited with Notepad or from the file explorer), Vault Lock restores it from there, **even without GitHub**, with its real modification date.
  - The copies are **encrypted with the same key** as the note (private notes with the private key, so a remembered password does not open them either). They are never decrypted, synced or shown by Obsidian.
  - Only the **latest version** of each note is kept, and a copy is rewritten only when its note changes. Closing and opening Obsidian take the same time as before; only the first time are all the copies written.
  - The copy follows the note: it moves when you move or rename the note, and it is deleted when you delete the note or when its folder is no longer encrypted on this device. Changing the password deletes the copies made with the old one, and they are made again with the new one. Turning the option off, or *Disable protection*, deletes the folder.
  - **When it is restored:** a closed private note changed outside Obsidian while Obsidian is open is restored at once. If Obsidian was closed, it is restored when the vault opens; and when you open the private folders, if only the key can see the change. The local copy is tried first, then GitHub (if sync is on). A message says which notes and from where.
  - Don't edit, move or delete anything inside `.vaultlock-backup` by hand.

## What's new in 1.12.2
- **Other plugins cannot damage an encrypted note open in the editor either.** 1.12.1 refused what you type; now a change made by another plugin (Linter, a template…) that cuts into the encrypted text is refused too. Adding properties on top is still allowed: they are dropped when the note is decrypted.

## What's new in 1.12.1
- **Encrypted notes can no longer be edited by mistake.** AES-GCM checks every character, so changing a single character of the encrypted text makes the note impossible to decrypt, by anyone. A note that is still encrypted (a closed private folder, a note that could not be decrypted…) now shows a **🔒 Encrypted note** card instead of its encrypted text, in the editor and in reading view, and typing, deleting, cutting, pasting, dragging and undoing are refused. Normal notes are not affected.
- **A damaged encrypted note is never uploaded to GitHub.** Before, it was uploaded as it was and replaced the good copy. Now the sync leaves it alone.
- **It is restored from GitHub on its own:** when unlocking, when opening the private folders or when syncing, Vault Lock brings back the last good copy: the current one or, if that one is damaged too, an older version from the repository's history (the last 30 versions of the note). It gets back its real modification date (`file.mtime`). A message lists the notes restored.
- **Restore by hand:** the **Restore from GitHub** button on the card, or the command *Restore the current note from GitHub (damaged encrypted note)*.
- **Fixed:** when locking with the private folders open, a private note that the closing sync downloaded from another device was written unencrypted on this device. It is now written encrypted.

## What's new in 1.12
- **Local encryption, simpler:** turn on **Local encryption** and, below it, list the **Folders encrypted locally**. Empty list = the whole vault; with folders, only those are encrypted and the rest stays as normal `.md` files (much faster to open). Your current settings are moved over automatically.
- **Private folders:** with folders listed, switch on **Keep them encrypted when the vault opens**. Those folders are not decrypted when Obsidian opens; only the 🔒 button opens them, and it always asks your password. They use a key of their own (same password, derived differently) that is **never remembered**, so they stay protected even with *Remember the password* on. Inactivity and closing Obsidian encrypt them again, and your other devices keep them encrypted too.
- **🔒 button = encryption on this device.** Its icon shows the state: **closed** = encrypted on this device, **open** = decrypted. Click it to encrypt, or (when closed) to open the private folders with your password.
- **🛡️ button = PIN lock** (before, the lock was the PIN and the shield was encryption).

## What's new in 1.11
- **Argon2id key (format v2).** The key is derived from your password with Argon2id (64 MiB of memory, 3 passes) instead of PBKDF2. Guessing passwords on graphics cards or specialised hardware becomes far more expensive, while opening Obsidian costs about the same (about 0.25 s on a computer; it does not run at all with a remembered password, nor when closing). Files are marked `%%VAULT-LOCK v2%%`.
- **Files from GitHub are checked before being applied.** In v2 each file is bound to its own path and its header is authenticated. A note that was moved, swapped, altered or replaced by plain text on GitHub is **not applied**: you are warned, and this device's copy is uploaded in its place. Internal files (2FA, settings backup) are never accepted unencrypted.
- **Safer names from GitHub.** Names that Windows or macOS would map onto another file are ignored with a warning (for example `.OBSIDIAN/…`, `.obsidian./…`, `CON.md`, names ending in a dot or a space, or the same name with different capitals). Before, such a name could write inside `.obsidian` on Windows or macOS.
- **Stronger passwords:** at least 14 characters mixing two kinds of characters, or a passphrase of 4 or more words (the safest: 4–5 random words). Only new passwords are checked.
- **A public repository stops sync** while something is meant to be encrypted on GitHub (anyone could see your file names).
- **Notes deleted from another device go to the system trash** (desktop) instead of being deleted for good.
- **A plain note that only starts with the `%%VAULT-LOCK` line** is no longer mistaken for an encrypted one (it is now encrypted like any other note).
- **Measure the key derivation** on each device: Settings → Vault Lock → Encryption → *Measure*, or the command *Measure the key derivation (Argon2id) on this device*.
- Vaults in the old format (v1) still open. *Settings → Vault Lock → Password → Upgrade the encryption to Argon2id* moves them to v2 keeping the password (changing the password does it too).

## Install on Windows (no commands)
1. **Back up your vault** (copy the whole folder somewhere else).
2. Unzip the file. You get a `vault-lock-crypt` folder with `main.js`, `manifest.json` and `styles.css` (what the plugin needs), plus `README.md`, `SPEC.md`, `tools/` and `argon2/` (documentation and tools).
3. In Windows Explorer, open your vault → `.obsidian` → `plugins` (create it if it doesn't exist) and paste the `vault-lock-crypt` folder inside.
4. In Obsidian: **Settings → Community plugins** → turn off *Restricted mode* → reload ↻ → enable **Vault Lock**.

## Updating to a new version
**The normal case (same plugin id `vault-lock-crypt`):** don't disable or delete anything.
- **Windows by hand:** replace `main.js`, `manifest.json` and `styles.css` inside `.obsidian/plugins/vault-lock-crypt` and restart Obsidian.
- **With BRAT:** upload the three files to a new release with a higher number (for example `1.5.1`) and click **Check for updates** in BRAT.

The settings (`data.json`) stay where they are, so the token and the sync history are kept.

**From 1.x to 2.0:** see *Moving to 2.0* above. Vaults created before 1.11 (PBKDF2 format) must first be upgraded with 1.15 (*Upgrade the encryption to Argon2id*).

**If the plugin ever gets deleted (or its `data.json`):** reinstall it and enter your password. The GitHub user, repository and token are restored from an encrypted copy kept inside the vault (`.vaultlock-config`), and the notes encrypted on this device are decrypted. **This device's own settings are not restored:** turn **Local encryption** on again (with its folders, private folders and automatic encryption time) before closing Obsidian, or the notes stay unencrypted on this device. If the files on GitHub are encrypted with a different key (for example because a new password was created by mistake), the plugin does not sync and warns you, so nothing gets duplicated.

**If you get repeated "(conflict …)" copies:** use **Settings → Vault Lock → Remove identical conflict copies** (or the command with the same name). It deletes copies identical to the original, or that differ only in the fields that never cause a conflict, and keeps the ones with real changes. If the copies differ only in a field that a plugin rewrites on each device (a date, a hash), add it to **Fields that never cause a conflict**.

## Install on iPhone/iPad (with BRAT, from inside Obsidian)
On iOS you can't copy the plugin into the `.obsidian` folder. The no-commands way is to publish it once on GitHub and install it with BRAT:

1. On github.com, create a **public** repository, for example `obsidian-vault-lock`. It only holds the plugin code, not your notes.
2. Upload `main.js`, `manifest.json` and `styles.css` with **Add file → Upload files**.
3. Click **Releases → Create a new release**, create a tag with the plugin version (for example `1.4.0`) and attach the same three files. Then click **Publish release**.
4. In Obsidian on the iPhone, go to **Settings → Community plugins**, search for **BRAT**, install it and enable it.
5. In BRAT, tap **Add beta plugin** and enter `your-user/obsidian-vault-lock`. Then enable **Vault Lock**.

You can install it the same way on Windows; BRAT will then tell you about updates.

⚠️ **On iOS, create the vault "On My iPhone", NOT in iCloud.** If it lives in iCloud, iCloud would upload the decrypted notes while you work.

## First upload to GitHub (a vault you already have locally)
1. Create an empty **private** repository (a different one from the plugin repository).
2. Create a token: GitHub → Settings → Developer settings → Personal access tokens → **Fine-grained tokens**.
   - Repository access: *Only select repositories* → the vault repository.
   - Permissions → Repository → **Contents: Read and write**.
3. In Settings → Vault Lock, turn on **Sync with GitHub** (it asks you to create the password if there is none yet) and fill in user, repository, branch and token. Click **Test connection** and then **Sync** in *Sync now* (or simply close Obsidian).

## Use the vault on another device (PC or iPhone)
1. Create an empty vault and install the plugin.
2. In Settings → Vault Lock, turn on **Sync with GitHub** and click **Download vault from GitHub** (or the same button on the screen that appears). Enter user, repository, branch, token and your usual password. Do not create a new password.
3. Give the device a name (or, if you reinstalled on a device that was already connected, pick it from the list: it keeps its folders). Then untick the GitHub folders you do not want on this device, and add subfolders if needed. Only then does the download start.
4. From then on:
   - Opening and decrypting downloads the changes from your other devices.
   - Closing Obsidian uploads yours, and so does *Sync after X minutes of inactivity*.
   - To sync at any time, use the 🔄 button in the sidebar.
   - If you edit the same note on two devices without syncing in between, the changes are merged when they are in different parts of the note (*Conflict resolution → Automatically merge*). If both changed the same lines, your version is kept and the GitHub one is saved as `note (conflict date).md`. If the two copies differ only in fields such as `updated` or `hash` (*Fields that never cause a conflict*), there is no conflict: the GitHub copy is kept.
   - If you change the password on one device, click **Reconnect to GitHub** on the others.

## Starting from scratch on GitHub (new repository)
To clean up the GitHub history you can delete the repository and create another empty one (with the same name or another):
1. Update the plugin on all your devices and sync on each of them, so nothing is pending.
2. On GitHub, delete the repository and create a new, **private**, empty one.
3. Edit your token (Fine-grained tokens) and give it access to the new repository: even with the same name, GitHub sees it as a different one.
4. If you changed the name, enter it in Settings → Vault Lock. Click **Sync**: the plugin detects that the repository is new and uploads everything, deleting nothing.
5. On your other devices, sync: they detect it too and delete nothing.

### From Obsidian itself: "Delete the repository and the settings"
In the **Danger zone**, at the end of Settings → Vault Lock, there is the red **Delete everything** button. It does in one step the same as deleting the repository by hand, without going to the website:
1. It asks you to confirm (*Yes / No*) and then for your password.
2. It shows the progress step by step: it checks the password and the repository, decrypts the notes encrypted on that device, **deletes the GitHub repository with all its content and history**, and deletes the plugin internal files and its settings (user, repository, token, password…).
3. When it finishes it tells you it is done. The plugin is as if freshly installed and your notes are still on the device, unencrypted.

- The token needs the **Administration: Read and write** permission (besides *Contents*). If it does not have it, the plugin stops without deleting anything and tells you how to add it. You can give it that permission just for this operation and remove it afterwards.
- On your other devices, the settings are not touched. The next time they try to sync they warn that the repository no longer exists, turn sync off and delete nothing. When you set up a new repository, everything is uploaded like the first time.
- It cannot be undone.

If you empty the repository by hand instead of deleting it, the plugin deletes nothing on your devices: it warns that files are missing and stops. In that case click **Restart sync** (Settings → Vault Lock → Sync with GitHub) and sync again.

## Settings, section by section
Everything is off by default: notes are normal `.md` files, like in Obsidian, and Vault Lock does nothing.

**Status** and, with *Sync with GitHub* on, **Storage usage** (2.1.4)
- What the repository takes on GitHub now: the total, a bar per first-level folder with its size and number of files (largest first), and apart: files at the top level, the copy of Obsidian's settings, Vault Lock's file list and, if there are any, files not made by Vault Lock (added on GitHub by hand). Sizes are those of the encrypted files, as GitHub stores them.
- **Whole repository, with its history:** GitHub keeps every version of every note, so the repository is larger than the files there now. This is the figure GitHub gives (it recalculates it from time to time, so it can lag behind a little). GitHub recommends that a repository stay under 1 GB, and strongly under 5 GB.
- Measured when you open the settings and the last measurement is older than the last sync (or than a day), and with **Refresh**. Only reads (a few requests); the vault must be unlocked. It also refreshes the list of GitHub folders that the devices table shows.
- **File list compressed** (2.1.5): says whether the file list on GitHub is compressed, or which devices still need Vault Lock 2.1.5 for it to be.

**Password** (shown when *Local encryption* or *Sync with GitHub* is on)
- Both need it: local encryption uses it, and the copy on GitHub and the GitHub token are encrypted with it. If there is none yet, turning on either switch opens the screen to create it (or to download the vault from GitHub).
- **Change password**, **Key derivation**.
- **Remember the password on this device:** when Obsidian opens, the password is not asked.
  - Not possible while notes are encrypted locally with the vault key: it would make that encryption pointless. **Private folders do not count**, because their key is never remembered.
  - The key, not the password, is stored in Obsidian's storage on this device (outside the vault, so it never travels to GitHub or to other copies). On Windows and macOS it is protected by your system user. **On iPhone/iPad** it is encrypted with a key the system keeps in its keychain, so a copy of the app's data alone does not open it; anyone who can use the unlocked iPhone still can. **On Android and on Linux without a keyring** the protection is weaker: anyone who can read the app's data could decrypt your GitHub copy. The setting says which case applies.
  - If you change the password on another device, it will be asked here once.

**Local encryption** (switch)
- **Folders**
  - **Folders encrypted locally** (one per line). **Empty = the whole vault.** With folders, only those are encrypted on this device and the rest stays as normal `.md` files (much faster to open, because only those folders are decrypted). Notes are stored encrypted when Obsidian closes, after the inactivity time or with the 🔒 button, and the password is needed to see them.
  - **Private folders** (one per line), right below: folders inside the ones encrypted locally that are also **private** (see below). Empty = none. A folder that is not encrypted locally cannot be private, and a private folder cannot be removed from *Folders encrypted locally* while it is private.
  - **Folders not encrypted locally** (only with the whole vault encrypted): the exceptions (faster; for notes without sensitive data).
  - Per-device settings, except the private folders, which are shared by your devices.
- **Local backup:** see *What's new in 1.13*.
- **Automatic encryption — Encrypt after X minutes of inactivity:** encrypts locally after the minutes you set, if there is something to encrypt (open private folders included). With the sync on and something changed, it syncs first. 0 = off.
- **Encrypt now — Apply now:** the same as the 🔒 button.

**Private folders**
- They are **not decrypted when Obsidian opens**, not even if you type the password to open the vault. Only the **🔒 button** decrypts them, and it always asks your password.
- They have **their own key**: it comes from the same password, but derived differently (Argon2id with other associated data), and it is **never stored** on the device. So *Remember the password* can stay on: the remembered key opens the vault but **cannot** decrypt the private folders.
- On GitHub they are also stored with that key, and the list of private folders is a repository setting: **your other devices (iPhone included) receive them encrypted and keep them closed** until you open them there with the 🔒 button and your password.
- They are encrypted again with the 🔒 button, after the inactivity time and always when Obsidian closes (also with *Close now*).
- Opening a private note while they are closed shows it read-only and asks for the password.
- A note created or edited in a private folder while it is closed cannot be encrypted yet (the key is not in memory): Vault Lock tells you, does not sync it, and encrypts it the next time you open and close the private folders.
- **Changing the list** (adding or removing a folder) asks your password: the folders added are encrypted with the private key right away and stay closed; the ones removed open with the vault again (they stay encrypted locally). Turning *Local encryption* off needs the private folders open; they are decrypted and the list is emptied.

**Sync with GitHub** (switch)
- Two-way and **always encrypted**. It syncs when Obsidian opens (if *Download changes when unlocking* is on), after the inactivity time, when Obsidian closes and with the 🔄 button.
- **GitHub sync:** user, repository, branch, token, commit message, *Download changes when unlocking*, **Test connection**, **Download vault from GitHub** (only on a device where Vault Lock is not set up yet) and **Restart sync**.
- **Devices connected to GitHub:** which folders go to each device (see below).
- **Automatic sync — Sync after X minutes of inactivity:** uploads your changes after that much inactivity (window unfocused or idle; on the iPhone, when you come back to the app after that time). Once per period of inactivity and **only if something changed**: an unchanged vault creates no commit and does not even contact GitHub. 0 = off; **minimum 10 minutes**. Independent of the encryption time.
  - About GitHub's limits: a sync with changes takes about 3 write requests (the notes go in batches of up to 300 per request) and one without changes creates no commit. Even every 10 minutes it is far below what GitHub allows (80 content-creating requests per minute and 500 per hour). The minimum is there to keep the history short.
- **Sync now — Apply now:** the same as the 🔄 button.
- **Largest file to upload (MB)** (2.1.16): larger files stay on this device and are not uploaded; the setting lists them. Default 25; 0 = no limit (what GitHub refuses is skipped). Each device has its own limit.
- **Conflicts — Conflict resolution** (2.1.6): *Automatically merge* (default) combines the changes made on two devices when they are in different parts of a note; *Create conflict file* always keeps your version and saves GitHub's as "(conflict …)". Only Markdown notes are merged.
- **Conflicts — Fields that never cause a conflict** (2.1.6): front matter fields such as `updated` or `hash` that Linter and similar plugins rewrite on each device. When the two copies of a note differ only in them, the GitHub copy is kept and no "(conflict …)" copy is made. Default: `updated, hash, modified, date modified`; empty = every difference is a conflict. **Remove identical conflict copies** is also here.
- With sync on, Obsidian asks for the password on opening even if nothing is encrypted locally, because the GitHub token is stored encrypted with it (unless *Remember the password* is on).

**Devices connected to GitHub** (inside *Sync with GitHub*)
- **This device** and its **Rename** button. You can name it before connecting to GitHub. A device without a name has no rules of its own (it still respects the other devices' *Only on this device* and holds its new folders), and asks for its name when Obsidian opens or when you sync by hand.
- **The table:** one row per folder (the first-level folders on GitHub, the ones with a rule and the subfolders you add with **Add a subfolder**), a **GitHub** column and one column per device. ✓ = there, — = not there, ⏳ = waiting (for that device to confirm, or for the next sync), ? = new folder of this device, not decided yet, empty = the folder is not on GitHub, nothing to sync (2.1.4). Hover a cell to see what it means; click it to change it:
  - **Your column**, on a ✓: *Not on this device*. It asks you to confirm; after the next sync (which first uploads your changes), the notes go to the trash. Notes with changes that could not be uploaded stay, and you are told. Clicking the — again brings the folder back on the next sync.
  - **Another device's column:** the same for that device. That device asks to confirm on its next sync; if it says no, the rule is withdrawn.
  - **GitHub**, on a folder of yours: *Only on this device*. After confirming, it is deleted from GitHub on the next sync; the other devices stop syncing it and ask whether to move their copies to the trash (if a device is actually this one, for example after reinstalling, untick it there). **No copy stays on GitHub**: if you lose this device, you lose those notes (the local backup only protects against damaged notes), and GitHub still keeps them in the repository's history. Clicking it again uploads the folder again.
  - **?** on a new folder: upload it, or keep it only on this device.
- **New folders:** a first-level folder created on this device is not uploaded until you decide. During an automatic sync (inactivity, closing) it is just held; you are asked when you are back, when Obsidian opens or when you sync by hand.
- **Questions never interrupt an automatic sync.** Until you answer, nothing changes for that folder.
- **Name guard:** a folder that is not on this device (*Not on this device*, or only on another device) cannot be created here: renaming a folder to that name is undone, and an empty folder with that name is removed. A note that another plugin creates there is left alone, with a warning: it is not synced.
- **Renaming a folder with rules** moves the rules with it, on every device.
- **Forget a device:** removes it from the table, after removing Vault Lock (or Obsidian) from it. It does not take its access away: for that, revoke its GitHub token or change the password.
- These rules decide what is copied where; they are not encryption. A device with your password could still download any folder from GitHub if its rules were changed. For notes that need a password even on a device where it is remembered, use private folders.

**Obsidian settings between devices** (shown when *Sync with GitHub* is on)
- Copies Obsidian's own settings, the `.obsidian` folder, through your repository. **Only when you ask**: nothing is uploaded or applied by itself.
- **What this device copies** (per device):
  - **Obsidian options:** the files directly inside `.obsidian`: general options, hotkeys, core plugins turned on and their settings (daily notes, templates, graph, bookmarks, saved workspaces, property types…).
  - **Community plugins:** each installed plugin, its code and its settings (`data.json`), and which ones are turned on.
  - **Themes and CSS snippets:** appearance options, themes and snippets.
  - **Tab layout** (off by default): the open tabs, splits and sidebars. Computers share one layout, and phones and tablets another (Obsidian keeps them in different files), so a phone never gets a computer's layout.
  - **Leave out:** paths inside `.obsidian`, one per line, that this device never uploads or applies, for example `plugins/obsidian-git` (a whole plugin), `plugins/copilot/data.json` (one plugin's settings) or `themes/Minimal`. What a device leaves out stays on GitHub as it is, for your other devices.
  - **Tell me when there are new settings:** after a sync, a message with a link says when GitHub has settings uploaded from another device that this device has not applied.
- **Upload this device's settings:** replaces the copy on GitHub with what is selected above. Only what changed is uploaded. If GitHub has settings uploaded from another device that this device has not applied yet, it asks first, so you do not overwrite them by mistake.
- **Download settings to this device:** shows what would change, grouped (options, plugins with their versions, themes and snippets, tab layout), marked *new* or *changed*. Untick what you do not want and click **Apply and reload**:
  - Every file is checked first (exact copy, encryption, path); if one fails, nothing is applied.
  - The plugins that change are turned off before their files are written, so they cannot save their old settings over the new ones. Then Obsidian reloads (with local encryption on, Vault Lock asks for your password as usual).
  - **Nothing is deleted on this device.** A plugin that the other device does not have stays installed here and keeps its state; the same for snippets.
  - Three files are merged instead of replaced: the list of plugins turned on (Vault Lock always stays on), the list of CSS snippets turned on, and the phone-only options of `app.json` (mobile toolbar, pull-down action…), which only come from a phone or tablet.
- **Never copied:** Vault Lock itself (its code, and its settings with your token and the sync history, belong to each device: install it by hand on each one) and its startup cover snippet. Also left out: `.git` and `node_modules` folders, system files and files over 50 MB.
- **Also as commands:** *Upload Obsidian settings to GitHub* and *Download Obsidian settings from GitHub*.
- **Password change:** the settings copy is re-encrypted with the new password together with your notes.
- **Typical use, new device:** install Vault Lock, *Download vault from GitHub*, then **Download settings**: after reloading, Obsidian looks and works like on your other device.
- Desktop-only plugins are copied to phones too (harmless: Obsidian does not load them there).

**Close Obsidian** (switch; computer only)
- **Off:** clicking the X applies what is on above (local encryption and sync) without asking.
- **On:** clicking the X shows a window with three buttons:
  - **Save and close:** encrypts locally and/or syncs, as set above.
  - **Close now (skip encryption and sync):** closes right away, for when you are in a hurry. Your notes are saved anyway (Obsidian saves them as you type). The notes stay unencrypted on this device until it encrypts again, and your changes are uploaded the next time Obsidian opens. If you edit the same notes on another device before that, you will get conflict copies. The private folders are encrypted anyway.
  - **Don't close.**
  - With no answer within 15 s, *Save and close* applies. The window only appears when there is something to do.
- **Protection when closing with the X** and **Close log** are always shown here.

**Advanced** (click to unfold)
- **Keep real modification dates**, **Measure the key derivation on this device** and **Restore dates from a copy** (see below).

**Danger zone**
- **Disable protection:** leaves everything decrypted, forgets the password and turns local encryption and sync off. Vault Lock then does nothing, as if it were not installed.
- **Delete the repository and the settings:** see above.

**Common combinations**
- **No local encryption + sync:** normal files on the device and an encrypted copy on GitHub. The fastest to open and close.
- **Private folders + sync + remembered password:** opens without asking anything; only the private folders stay encrypted (on every device) until you open them with 🔒 and your password.
- **Some folders encrypted, some of them also private + sync:** the encrypted ones open with the vault password, the private ones only with the 🔒 button.
- **Local encryption + sync:** everything encrypted in both places.
- **Local encryption without sync:** only on this device.

## Recovering your notes without Obsidian
`tools/vault-lock-decrypt.py` decrypts the copy on GitHub with an implementation that shares no code with the plugin (Python and OpenSSL):
1. On GitHub, open the repository → **Code → Download ZIP** (or clone it).
2. Install Python 3 and the `cryptography` package, version 44 or later: `pip install --upgrade cryptography`.
3. Run `python3 vault-lock-decrypt.py the-zip-or-folder output-folder` and type your password. Add `--settings` to also decrypt the copy of your Obsidian settings (2.1) into `output-folder/.obsidian`.

It checks every file (its name, its exact copy, its encryption and its path), writes the notes with their real dates, and lists any file that does not pass. It is also a way to check, on your own, what the plugin uploads.

## How it works: closing, buttons and inactivity
- **When Obsidian closes (the X):** what is on in *Local encryption* and *Sync with GitHub* applies. If nothing changed since the last sync, GitHub is not contacted. With **Close Obsidian** on, you choose each time: *Save and close*, *Close now* or *Don't close*.
- **🔒 button (encryption on this device):** the icon shows the state — **closed** = encrypted on this device, **open** = decrypted (or nothing to encrypt). When open, a click encrypts locally (the whole vault, the listed folders and the open private folders). When the private folders are closed, a click asks the password and opens them.
- **🔄 Sync button:** only syncs, if sync is on. It does not encrypt your files. If GitHub is not configured, it tells you.
- **Two inactivity timers:** *Encrypt after X minutes* (Local encryption) and *Sync after X minutes* (Sync with GitHub). Each acts once per period of inactivity. On the iPhone, where there is no "closing Obsidian", they are what keeps things encrypted and synced.

**Other things:**
- **Another vault from the lock screen (computer):** *Open another vault* opens Obsidian's vault manager. The vault you choose opens in its own window; this one stays locked until you unlock it or close its window.
- When Obsidian opens, it asks for the password if there are encrypted notes or if something is on (local encryption or sync), because it needs it to do so, unless it is remembered on this device.
- Everything on GitHub is encrypted: the notes, the file list (`.vaultlock-manifest`), the backup of the GitHub settings and, if you upload it, the copy of your Obsidian settings (`settings/`). An unencrypted file that appears on GitHub is never applied.
- **Security check when syncing.** The file list must authenticate with your key; every file must be exactly the copy the list pins, authenticate and belong to its path. Anything else (a file taken back to an older version, deleted or added on GitHub) is not applied, a message lists it (also in the close log) and the repository is put back as the list says. If the whole repository was taken back to an earlier version, nothing is synced until you decide (**Restart sync**, if it was you). A file encrypted with another key (the password was changed on another device) is listed too, but left alone: use **Reconnect to GitHub**.
- **Public repository:** while something is meant to be encrypted on GitHub, Vault Lock refuses to sync with a public repository. Make it private on GitHub and sync again.
- The `.obsidian` and `.git` folders are not part of the sync. A copy of `.obsidian` travels only through *Obsidian settings between devices*, when you ask.
- **Blank screen when Obsidian opens:** if the next startup will ask for the password, Vault Lock enables a CSS snippet (`vault-lock-cover`, in *Settings → Appearance → CSS snippets*). Obsidian loads it before any plugin, so on startup the window stays blank until the password screen appears, instead of showing the last open note and the file list. The plugin creates and removes it on its own: it is removed when no longer needed (for example, without local encryption and with the password remembered) and when Vault Lock is disabled or uninstalled. If the plugin never loads, the window is shown anyway after 20 seconds.
  Also, in that case, **closing Obsidian with the X closes the note tabs** (after saving them) and saves your tab and panel layout. Obsidian then starts with no note open, and on unlocking everything reopens as it was. In *Settings → Vault Lock → Close Obsidian → Close log* you can see on each startup whether the window was already hidden when the plugin loaded.
- **Real modification dates** (*Keep real modification dates* setting, on by default): encrypting, decrypting and syncing do not change the notes' modification date (`file.mtime` in bases). Since Git does not store dates, the encrypted file list on GitHub (`.vaultlock-manifest`) keeps the real date of each file; that way, a note downloaded on another device arrives with the date it was edited, not the download date. Vault Lock never changes the date of a note that has not changed: that date is set by Obsidian (or by the plugin that rewrites the note, such as Linter). Dates already changed by earlier versions of the plugin cannot be recovered. 
- **Creation date:** the file list also stores the oldest known creation date of each note. On the iPhone it is applied when downloading; on Windows it cannot be, because Windows does not let a program change a file's creation date (a downloaded note is "born" on the download day). In templates (Templater, Linter…) use the real date with:
  ```js
  app.plugins.getPlugin("vault-lock-crypt").createdTime(file)   // milliseconds
  ```
  It returns the oldest known creation date (including other devices') and never one later than the modification date. It follows the note if you rename or move it.
- **Templates that only touch properties:** so they do not change the modification date, they can write while keeping it: `app.fileManager.processFrontMatter(file, fn, { mtime: file.stat.mtime })`. Vault Lock still detects the change and syncs it, even if neither the file's date nor its size changes.
- **Restore dates from a copy** (computer only, in *Settings → Vault Lock → Advanced*): choose the folder of an old copy of the vault (unencrypted, or encrypted by Vault Lock with the current key — a copy from before a password change or an upgrade to v2 must be unencrypted). Notes that are still identical to the copy get back their modification and creation dates if the copy's are older; so do notes you have moved or renamed, if their content is unique. Notes that have changed since then are left alone. Restored dates are saved to GitHub on the next sync: a device that downloads the note again gets it with that date, and `createdTime` knows it on all of them; on devices that already have the note, its date is not changed.
- When decrypting, the notes you had open are reloaded right away. Obsidian keeps re-indexing the rest in the background for a while, so search, bases and links can take a little while to catch up in very large vaults.
- When encrypting, your tabs and sidebars stay as they were, covered by the password screen. Only views that could rewrite an encrypted file (canvas, Excalidraw…) are closed temporarily, and they reopen when you decrypt.

## Check that it encrypts on close (Windows)
1. Go to **Settings → Vault Lock** and look for **"Protection when closing with the X"**. It should say ✅ Active.
2. Close Obsidian with the X. You'll see the "Encrypting…" screen for a few seconds and then it closes by itself.
3. Open a `.md` note with Notepad. You should only see `%%VAULT-LOCK v2%%` followed by unreadable text.
4. If something goes wrong, open **Settings → Vault Lock → Close Obsidian → Close log → Show last lines**. The file is `.obsidian/plugins/vault-lock-crypt/close-log.txt`.

## What Vault Lock protects, and what it does not
- **On GitHub:** the content, and since 2.0 the names of notes and folders. Still visible: how many files there are, their approximate sizes (rounded), when you sync, which files change together, the repository and account names, and the commit messages (by default, only a date). Anyone with your password and a copy of the repository can decrypt it: the password is the only secret, so use a passphrase of several random words. A public repository is refused.
- **On this device, with the vault encrypted:** the content of the notes encrypted here. File and folder names, sizes, dates and the `.obsidian` folder (settings, recently opened files) are visible; `.vaultlock-backup` shows the names of the notes encrypted here.
- **On this device, with the vault open (or without local encryption):** your notes are normal files on disk, readable by anything that can read your disk: malware, backups, Windows Search, OneDrive or another sync client if the vault is inside its folder (the settings warn you). Local encryption protects while it is locked, not against those.
- **Copies Vault Lock does not control:** Obsidian keeps a cache of titles, links and tags, and its core plugin *File recovery* keeps complete copies of your notes outside the vault (7 days by default), also of notes encrypted here. Turn it off if that matters (the settings warn you).
- **The trash:** what Vault Lock removes (folder rules, files deleted on another device) goes to the Recycle Bin or to Obsidian's `.trash` encrypted, with its name and folder visible. What you delete in Obsidian goes as Obsidian sends it: unencrypted while the vault is open.
- **Traces on the disk:** when a note is encrypted, the file is rewritten, but on an SSD the old readable data can remain in places the system no longer uses. Only full-disk encryption covers that (BitLocker on Windows, FileVault on macOS; iPhones always have it).
- **Client data at work:** encryption does not make it compliant to keep company or client data outside the company's systems. Keep those folders as *Only on this device* on the work computer: they never reach GitHub.

## Other plugins that modify notes (Linter, templates…)
- When encrypting, Vault Lock first closes the tabs of the notes it is about to encrypt (while they are still plain) and reopens them on unlock. That way no editor keeps the encrypted text.
- If another plugin still adds properties (YAML) to a note while it is encrypted, Vault Lock detects it when decrypting: it drops what was added, recovers the note as it was and tells you. Also if that damaged note comes from GitHub.
- In your templates, the safest is not to touch encrypted notes: if the content starts with `%%VAULT-LOCK v`, the template should do nothing.
- In the editor an encrypted note cannot be edited (you see the 🔒 card). If something outside the editor changes its encrypted text anyway, the note is damaged: Vault Lock does not upload it and restores it from the local backup or from GitHub (see *What's new in 1.13* and *1.12.1*).

## Limitations
- **File and folder names are not encrypted on this device:** they are visible in Windows Explorer (on GitHub they are hidden). Inside Obsidian they are not visible at startup (blank screen until the password).
- Obsidian pop-out windows (notes opened in a separate window) are not covered at startup.
- **If you forget the password, there is no way to recover the notes.**
- A device that downloads the vault for the first time cannot know whether the repository was taken back to an earlier version (it has no previous version to compare with); the devices that already synced it do detect it. Keep the token private and the repository private.
- Files on GitHub whose names are not safe on a device (ending in a dot or a space, reserved Windows names, the same name with different capitals on Windows/macOS) are ignored there with a warning: rename them on the device that created them.
- Don't work on two devices at the same time: close Obsidian on one before opening it on the other.
- Every device must run 2.0: versions 1.x cannot read a 2.0 repository.
- Don't use OneDrive, iCloud or another sync tool (such as Obsidian Git) on this vault: they upload the decrypted notes.
- A damaged encrypted note can only be restored if there is a good copy of it: in the local backup, or on GitHub (the current one or one of its last 30 versions). With the local backup off and without GitHub, it cannot be recovered.
- The local backup only protects against damage to the notes, not against losing the device or the whole vault folder: for that, use GitHub sync or a copy of the vault elsewhere.
- With the private folders **closed**, Vault Lock can only see some kinds of damage to a private note (missing or added characters). Other changes are only detected when you open the private folders (until then the note may be uploaded as it is); it is then restored from the local backup or the history.
- To uninstall: decrypt → Settings → Vault Lock → Danger zone → **Disable protection**, then uninstall the plugin.

## Using Obsidian without it, without uninstalling
While no password is set (a new install, or after **Disable protection**), Vault Lock asks for nothing when Obsidian opens, encrypts nothing, syncs nothing, does not cover the window or close tabs, and shows no sidebar icons. It is like using Obsidian without the plugin. To use it again, turn on *Local encryption* or *Sync with GitHub* in its settings: the screen to create the password (or download the vault from GitHub) appears.

## Format and review
`SPEC.md` describes every format (keys, encrypted files, the GitHub repository, the remembered key) in enough detail to decrypt a vault without the plugin. The Argon2id code that runs in WebAssembly is in `argon2/argon2id.c`; `argon2/build.sh` rebuilds it, and the result must be identical to `ARGON2_WASM_B64` in `main.js`.

## Language
This version is in English. The Spanish versions (1.x) cannot read a 2.0 repository.
