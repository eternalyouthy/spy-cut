# Design decisions

Each entry records a choice the brief left open (or a deviation from it), with the reason.
Measurements are reported without machine-specific details.

## D1 — Own `WinVerifyTrust` P/Invoke instead of `Get-AuthenticodeSignature`

`Get-AuthenticodeSignature` lets the certificate chain engine fetch missing intermediates or
revocation data from the internet. That conflicts with "no outbound network calls".
`src/Core/Signature.cs` calls `WinVerifyTrust` with `WTD_REVOKE_NONE`,
`WTD_REVOCATION_CHECK_NONE` and `WTD_CACHE_ONLY_URL_RETRIEVAL`. Files without an embedded
signature are looked up in the system catalogs (`CryptCATAdminAcquireContext2`,
`CryptCATAdminCalcHashFromFileHandle2`, `CryptCATAdminEnumCatalogFromHash`, SHA-256 then
SHA-1). The result matched `Get-AuthenticodeSignature` on embedded-signed,
catalog-signed, unsigned and tampered test files. It took 12–30 ms per Windows system
binary.

Signature checks still never run on the hot path. They run at discovery and rediscovery, go
into a cache keyed by `(path, LastWriteTimeUtc, Length)`, and are re-checked only when the key
changes.

Trade-off: without revocation checks, a revoked but otherwise valid certificate still passes.
That is acceptable for a tripwire: the alternative is network access during verification.

## D2 — Trust model for legitimate executables

| Signature | Signer | Folder | Result |
|---|---|---|---|
| valid | in the app's `signers` list | any | trusted (`signature`) |
| valid | not in the list | any | **not** trusted (`unexpected-signer`), warned at install |
| none | — | admin-only (Program Files, WindowsApps) | trusted by path (`path`) |
| none / invalid | — | user-writable | **not** trusted |

"User-writable" is decided from the ACLs of the file and its parent folder: any allow ACE
with write, delete, change-permissions or take-ownership rights for a principal other than
SYSTEM, Administrators, TrustedInstaller, LocalService or NetworkService counts. A
non-privileged owner also counts. Deny ACEs are ignored, which errs on the safe side.

If none of an app's executables can be trusted, the app is marked `unverifiable` and is
not armed. Arming it would make the app's own reads raise alerts. An unknown signer is
never auto-accepted. Discovery flags it, and the fix is to add the signer to the catalog.
On the test machine this caught Steam's real signer CN, `Valve`, which the catalog lacked.

## D3 — SACL shape (milestone 2 applies it, discovery computes it)

* An `inPlace` file gets an audit ACE on the file itself.
* A `replaced` file gets an ACE on its parent folder with flags
  `ObjectInherit | NoPropagateInherit | InheritOnly`: direct child files only, never the
  folder itself. The watcher then filters by file name.
* A `dir` with `inherit: files` gets the same flags as a `replaced` file's parent folder.
* A `dir` with `inherit: all` gets `ObjectInherit | InheritOnly` and no `ContainerInherit`.
  Files at every depth get the ACE as an effective ACE. Subfolders receive it only as
  inherit-only, so they never produce events themselves.

`ReadData` and `ListDirectory` are the same bit (`0x1`). Because no folder carries an
effective ACE, browsing a folder in Explorer never produces an event; only reading a file's
contents does.

## D4 — Install folder layout and ACL

```
%ProgramData%\StealerTrap\
  app\     code copied from the checkout + app\bin\StealerTrap.Core.dll
  data\    config.json, state.json, sigcache.json
  logs\    stealertrap.log (rotated at 5 MB)
  reports\ alert reports (milestone 3)
```

Only SYSTEM and Administrators have any access, including read: inheritance is removed,
foreign explicit ACEs are deleted, and the owner is set to Administrators. Denying read to
normal users keeps user-level malware from reading the whitelist, the monitored-file list
or the restore shortcut name (milestone 4). Install refuses to continue if the folder or a
parent is a reparse point, so a pre-created junction cannot redirect SYSTEM's writes.

## D5 — Runtime data can never be written into the repository

Every runtime write goes through `Assert-STRuntimePath`. It throws unless the target is
inside `data\`, `logs\`, `reports\` or `quarantine\` of the install root. It also throws
when the target is under the folder the code was loaded from, such as a git checkout.
`install.ps1 -DryRun` writes nothing at all.

## D6 — Per-user folders come from the user's hive

* `User Shell Folders` and the user's `Environment` key are read with
  `DoNotExpandEnvironmentNames`. They are expanded with that user's own variables, never
  with the caller's `%USERPROFILE%` or `%APPDATA%`. If a variable stays unresolved, the
  profile default is used instead.
* Logged-off users' hives are loaded temporarily (`reg.exe load` under a random key name)
  when elevated, then unloaded.
* Profiles come from `ProfileList`: `S-1-5-21-*` (local and domain) and `S-1-12-1-*`
  (Entra ID). Temporary and `.bak` profiles are skipped.

## D7 — Untrusted inputs during discovery

`profiles.ini`, registry values and folder contents are all user-controlled, and discovery
runs as an administrator or SYSTEM. So:

* `profiles.ini` relative paths containing `..` are ignored. Absolute profile paths are
  accepted only inside the user's own profile folder.
* Reparse points are never followed. A root or target behind one is skipped with a
  warning.
* Nothing from discovery is ever passed to `Invoke-Expression` or into a command string.

## D8 — Bounded search for portable apps

One breadth-first pass per user and one for machine folders check all search markers at
once. Depth limits:

| Search root | Depth |
|---|---|
| Desktop, Downloads, Documents | 3 |
| AppData, LocalAppData, profile folder | 2 |
| Program Files | 2 |
| System drive root | 1 |

The pass shares one deadline (20 s by default) and skips `Windows`, `WindowsApps`,
`node_modules`, `.git` and similar folders. Apps with fixed roots are processed first, so
the installed Telegram's folder is not re-claimed as a "portable" one. On the test machine
the search added about 5 s.

## D9 — C# core compiled once, in a child process

`install.ps1` compiles `src\Core\*.cs` with `Add-Type -OutputAssembly` in a separate
`powershell.exe`, so the installer's own session never holds the types in memory. It
records the DLL's SHA-256 in `config.json`. Loading checks the hash and refuses a mismatch
(tested). If the DLL cannot be loaded, the installer falls back to in-memory compilation
and records the reason. This is a guess at what Smart App Control would do. **Not tested
yet with Smart App Control on: open item for milestone 5.**

## D10 — Default mode is `Test` until v1.0

Response actions (kill, lockdown) arrive in milestone 3. Until v1.0 is stabilized, a plain
`install.ps1` installs in report-only mode. `-Mode Armed` is explicit.

## D11 — No `.txt` restore token

Restoring the network through a SACL-watched `.txt` file on the Desktop was rejected:
stealer file-grabbers read `.txt` files from the Desktop, so the malware itself could
restore the network. Restore will be an elevated shortcut instead (UAC on the secure
desktop), in milestone 4.

## D12 — Tests use Pester 3.4 syntax

Windows ships Pester 3.4.0. The tests use the legacy `Should Be` syntax, so they run with
the inbox version and with Pester 4.10 in CI without installing anything locally.

## D13 — The event callback is C#; PowerShell only handles what survives the filter

`EventLogWatcher` raises its event on a thread-pool thread without a PowerShell runspace.
`src/Core/Pump.cs` handles the callback entirely in C#:

1. read eight fields through an `EventLogPropertySelector`;
2. `Dispose()` the record;
3. run `TargetFilter.Evaluate`;
4. enqueue only alerts and verification results into a bounded `BlockingCollection`.

The PowerShell loop blocks on that queue with a 500 ms timeout.

The XPath query holds only event IDs, an optional backlog bound (`EventRecordID >` the
last processed record, at most 10 minutes back) and up to five exact process exclusions.
Those exclusions are only for verified Windows readers in admin-only folders (Defender,
Windows Search), never for anything user-writable, because an XPath exclusion skips the
signature check. A test runs the generated query through the real event-log engine.

Measured cost per event in the filter, on the development machine:

* about 5 µs on the alert path;
* about 106 µs when the owning app reads its own file. Nearly all of that is the stat call
  that proves the cached signature still belongs to the binary on disk.

We keep that stat rather than memoizing it: a memo would let someone swap a binary in a
user-writable app folder inside the memo window.

## D14 — Suspend → verify → resume, with a crash ledger

When a process matches a whitelisted path but has no fresh signature cache entry (an app
just auto-updated), the pump:

1. **suspends** it (`NtSuspendProcess`), but only after confirming the PID still runs that
   image and started before the event, so a reused PID is never suspended;
2. verifies the binary on a dedicated thread with a 10 s budget;
3. resumes it, or reports it.

Protected processes are never suspended: PID ≤ 4, the watcher itself, and the genuine
`smss`, `csrss`, `wininit`, `winlogon`, `services`, `lsass`, `svchost`, `dwm`, `conhost`
and similar. "Genuine" is matched by full path under `System32`, plus `explorer.exe` in
the Windows folder. A fake `svchost.exe` in `%TEMP%` is not protected.

Suspended PIDs are written to `data\suspended.txt` together with their creation time. A
watcher that crashed mid-verification therefore cannot leave an app frozen: the next
watcher start and `uninstall.ps1` resume everything in the ledger whose creation time still
matches.

In milestone 2 the process is always resumed, even when verification fails, because there
is no kill yet. `HoldOnVerifyFailure` keeps it suspended for the kill in milestone 3.

Events replayed from the backlog (the watcher was down) are reported but never acted on.

## D15 — Audited reads through unknown names are alerts

Every 4663 event comes from a SACL, in practice from ours. Normally its object name is in the
target list or inside an armed folder. When it is neither, the file was opened under a
different name:

* a hard link (the SACL lives in the file's security descriptor, which all links share);
* an NT device path;
* an alias that normalization could not map.

Device paths and 8.3 short names are mapped back first (`PathNorm`). If the name is still
unknown, the event is an alert unless a trusted principal made the read. This closes the
"hard-link the cookie DB into `%TEMP%` and read it there" bypass.

## D16 — SACL arming is reversible and only touches our own ACE

* Each target gets one ACE: Everyone (`S-1-1-0`), `ReadData`, Success.
* `.NET` `FileSecurity` is read and written with only the `Audit` section, so DACL and owner
  are never rewritten. `SeSecurityPrivilege` is enabled explicitly with
  `AdjustTokenPrivileges` first.
* An identical ACE that existed before install is recorded as `preexisting` and never
  removed.
* `Sync-STSacls` is the single routine used by install, rediscover and the watchdog. It:
  * arms new targets;
  * re-arms lost SACLs, counting the losses per path in `state.json`, which shows which
    files apps rewrite;
  * disarms targets that disappeared.
* Losing SACLs on more than half of the targets at once (and at least 3) raises a tamper
  alert. Losing one now and then is normal app behaviour.

## D17 — One machine-wide lock for config/state/cache

Install, rediscover (SYSTEM task), the watchdog (SYSTEM task) and the watcher all
read-modify-write files in `data\`. They serialize on the named mutex
`Global\StealerTrap.Data`, whose ACL allows only SYSTEM and Administrators. Rediscovery
runs its slow signature checks outside the lock and merges the cache inside it.

## D18 — Watcher restarts: crash, hang, and a planned one every 24 h

* The `Watcher` task restarts on failure.
* The watchdog restarts the watcher when its heartbeat is older than 3 minutes, and also
  after 24 h of uptime to contain slow leaks in long-running PowerShell 5.1 processes.
* The heartbeat records working set, private bytes, handles and all counters, so the 48 h
  soak test (milestone 5) can be read straight from it.
* Report-only mode writes incident reports to `%ProgramData%\StealerTrap\reports`.
  Desktop copies and the message box come with milestone 3.

## Open items

* **License.** The repository was created with AGPL-3.0. The brief asked for MIT. The
  repository owner decides; nothing was changed.
* **Edge "import browser data from Chrome on each launch".** Where this setting lives on
  current builds is not verified yet. Detecting it moves to milestone 3, together with the
  low-severity "signed browser reads another browser's store" path.
* **`verified: false` catalog entries.** Paths, save modes and signers for those apps still
  need checking on real installs. On the development machine, Chrome, Edge, Brave, Opera,
  Telegram, WhatsApp, Discord and Steam were found. Their executables verified with the
  catalog's signers, after the Steam fix in D2.
* **Milestone 2 elevated verification.** The parts that need elevation are covered by a
  test that runs only elevated with `STEALERTRAP_E2E=1`:
  * SACL writes;
  * audit policy;
  * Security-log subscription;
  * read → alert end-to-end.

  CI runs it. Event rates, latency and the atomic-replacement behaviour per app still need
  measuring on a real install (milestone 5).
* **Pumping 4688 (process creation)** for a PID → parent map is deferred. Snapshots read
  the parent and command line directly from the live process (`NtQueryInformationProcess`).
* **WhatsApp.** It rotates numbered `nondb_settings*.dat` files, so its items are
  `replaced` (folder SACL + name filter). Which file actually holds the session key on
  current builds is still to be confirmed.

## D19 — Emergency network restore that needs no generated file

The Restore shortcut is generated at install (milestone 4), so it can be missing: the install
failed half-way, the user deleted it, or the milestone isn't there yet. A false-positive
lockdown must still be reversible offline by a human. `emergency-restore.ps1` (and a
double-clickable `emergency-restore.cmd`) does that and depends on nothing generated:

* It is standalone (no module imports, no core DLL) and tolerates a missing or damaged
  `state.json`. Elevation (UAC) is the gate, as for the Restore shortcut (see D11).
* It switches to Test mode **before** lifting the lockdown, so a repeating false positive
  cannot re-lock the network. `-KeepProtection` opts out.
* Elevated, it hands over to the copy in the protected install folder when one exists,
  rather than running the copy in a user-writable checkout.
* Without a lockdown record it never silently re-enables adapters: it lists the disabled
  physical adapters and asks (`-EnableAllAdapters` to skip the question).

This fixes a contract the lockdown code (milestone 3) must keep:

* every lockdown firewall rule has `Grouping = "StealerTrap"` and a name starting with
  `"StealerTrap "`, so `netsh advfirewall firewall set rule group="StealerTrap" new enable=no`
  lifts the firewall part even with no StealerTrap file left;
* `state.json` gets `lockdown = { active, startedUtc, incidentId, disabledAdapters:
  [{ name, interfaceGuid }], profilesTurnedOn: [NET_FW_PROFILE2 values] }` and a top-level
  `hotlist` array. The emergency restore sets `active = false`, `endedUtc`,
  `endedBy = "emergency-restore"` and empties `hotlist`; the watcher and watchdog must treat
  that as a completed restore and never re-apply it.
