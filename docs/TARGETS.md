# `src/targets.json` — catalog schema

Everything SpyCut monitors is described here, so adding an app needs no code change.
`tests/Discovery.Tests.ps1` validates the shipped file on every CI run (`Test-STCatalog`).

## Path tokens

Paths never contain literal drive letters or user names. They start with a token that
discovery expands **per user** (from that user's own registry hive, so OneDrive/GPO
redirection works) or per machine:

| Token | Meaning |
|---|---|
| `{UserProfile}` `{AppData}` `{LocalAppData}` `{Desktop}` `{Documents}` `{Downloads}` | the user's folders |
| `{ProgramFiles}` `{ProgramFilesX86}` `{ProgramData}` `{SystemRoot}` | machine folders (registry / known-folder APIs) |
| `{Root}` | the discovered app root; only in `executables` (portable apps, Steam) |

`*` and `?` are allowed in any path segment (`Discord\app-*\Discord.exe`,
`Opera\*\opera.exe`). Reparse points (junctions, symlinks) are never followed.

## App entry

| Field | Required | Meaning |
|---|---|---|
| `id`, `name` | yes | stable id (`[a-z0-9-]+`) and display name |
| `category` | yes | `browser-chromium`, `browser-gecko`, `messenger`, `wallet`, `gaming`, `vpn`, `other` |
| `scope` | yes | `user` (discovered per profile) or `machine` (once) |
| `layout` | yes | `chromium` (profiles = `profileDirs` with `profileMarker`), `gecko` (profiles from `profiles.ini`), `files` (no profiles) |
| `roots` | yes, may be empty | candidate data folders |
| `rootMarkers` | yes | a root counts only if one of these exists below it |
| `registryRoots` | no | `{hive, key, value}` (hive `HKLM` or `HKCU`) whose data is a root (e.g. Steam) |
| `search` | no | `{marker}`: bounded search for portable installs (depth- and time-limited) |
| `rootItems`, `profileItems` | yes (one of) | sensitive items, inline or `"@setName"` from `itemSets` |
| `extraProfileItems` | no | items added to the profile set (e.g. Yandex) |
| `executables` | yes, may be empty | the app's legitimate executables (patterns) |
| `appPaths` | no | `App Paths` registry names; their folder is added to `executables` |
| `uninstall` | no | regex on the Uninstall `DisplayName`; `InstallLocation`/`DisplayIcon` folders are added |
| `package` | no | MSIX package name; its install folder is added |
| `signers` | yes, may be empty | expected Authenticode signer names (certificate CN) |
| `browserImages` | browsers | process image names, used by the browser-launch sensor (v1.1) and to recognise the browser in a folder that is not listed (signed by one of `signers`, writable by administrators only) |
| `readers` | no | other vendors' tools that read **this app's** data by design: `{id, name, executables, signers}` (see Readers) |
| `unverifiableAt` | no | places where a legitimate reader of this data is unsigned **and** in a folder the user can change (Git for Windows, installed for one user). If one exists, the app is not armed (`unverifiable`): arming would stop that program |
| `verified` | no | `false` = paths, save modes or signers not yet confirmed on a real install |

## Items

```json
{ "path": "Login Data", "type": "file", "save": "inPlace" }
{ "path": "Local State", "type": "file", "save": "replaced" }
{ "path": "Local Storage\\leveldb", "type": "dir", "inherit": "all" }
{ "path": "tdata\\*", "type": "dir", "inherit": "all", "regex": "^[0-9A-F]{16}$" }
```

* `file` + `save: inPlace`: the app modifies the file in place; the SACL goes on the file.
* `file` + `save: replaced`: the app writes a temp file and renames it over the original,
  which drops a per-file SACL. The SACL goes on the **parent folder** with "this folder's
  files only" inheritance, and the watcher keeps only events whose file name matches.
* `dir` + `inherit: files`: direct child files of the folder (also files created later).
* `dir` + `inherit: all`: files in the whole subtree.
* Folder SACLs are always *inherit-only*: listing a folder (Explorer) never produces an
  event; only reading a file's contents does.
* `{Wallet}` in a path expands to every id in `walletExtensions`.
* `regex` filters the leaf name of a wildcard item.
* `label` is what reports call the item instead of its path ("private key").
* The app `ssh` also gets every other file in its folder that *contains* a private key, because keys may have any name.
  The list of names only saves the look into the file.

Which files are `replaced` vs `inPlace` must be measured on current app builds (open the app,
change a setting, close it, check whether the file's SACL survived). The watchdog (milestone 2)
re-arms lost SACLs and counts them, which shows when an entry needs to change.

## Readers

`systemReaders` (Defender, Windows Search, OneDrive) are always whitelisted, by path **and**
signature. A reader may have `folders` (same placeholders as paths, `*` within one path segment): it is
then trusted only inside them. OneDrive has it, for the Desktop, Documents and OneDrive folders. List the
exact executables of a reader that lives in a user-writable folder, never `*.exe`: its publisher signs
script hosts too. `thirdPartyReaders` (antivirus, backup, sync) are proposed at install when their
`detect` regex matches an installed program's `DisplayName`; the user confirms each one.

An app's own `readers` list is narrower: those executables (path **and** signer, as always) may
read that one app's data and nothing else. Example: NVIDIA's container service reads Steam's
`config\loginusers.vdf` and `config.vdf` every night to find the game library. The same process
reading a browser's passwords is a normal alert; it gets no "known app" leniency elsewhere.
Prefer this over a global reader whenever a tool has a reason to touch only one app.

`"unsigned": true` (with empty `signers`) trusts such a reader by its path alone. Only for exact files below Program Files, where
no normal user can change them. The only one is the `ssh` of Git for Windows ([D76](DECISIONS.md)).
