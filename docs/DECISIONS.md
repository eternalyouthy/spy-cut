# Design decisions

Why SpyCut works the way it does: each entry records a choice, the reason for it, and the
alternatives that were considered and rejected. Read this before proposing a change to how
detection, response or restore work; many obvious ideas (decrypting traffic to see what leaked,
a restore token file, capping CPU for unsigned programs) are already discussed here.

How to read it:

* Entries are numbered in the order they were made. The code refers to them by number (`D2`,
  `D43`), so numbers never change and entries are not deleted.
* A later entry can replace part of an earlier one; the earlier entry then says so in a status line.
* *Status: planned* means the design is decided but not implemented yet.
* Measurements are reported without machine-specific details.
* Open questions are collected at the end, under [Open items](#open-items).

If you read only a few: D2 (what makes a program trusted), D21 and D22 (how a process is stopped
safely), D24 (quarantine), D11 and D19 (why restore needs a human), D51 (why turning the firewall
off does not lift a lockdown), D44 (learning without trusting a stealer), D47 (the leak verdict),
D49 (when one app may read another app's data).

## Index by topic

**What the tool trusts**

* [D2](#d2--trust-model-for-legitimate-executables) Trust model for legitimate executables
* [D46](#d46--an-app-with-known-signers-never-trusts-an-unsigned-file-on-its-path) An app with known signers never trusts an unsigned file on its path
* [D1](#d1--own-winverifytrust-pinvoke-instead-of-get-authenticodesignature) Own WinVerifyTrust P/Invoke instead of Get-AuthenticodeSignature
* [D14](#d14--suspend--verify--resume-with-a-crash-ledger) Suspend → verify → resume, with a crash ledger
* [D28](#d28--false-positive-whitelisting-signer-or-a-pinned-version) False-positive whitelisting: signer, or a pinned version
* [D33](#d33--registry-hints-from-a-users-hive-do-not-widen-the-whitelist) Registry hints from a user's hive do not widen the whitelist
* [D53](#d53--a-renamed-store-a-swapped-program-and-readers-that-could-read-everything) A renamed store, a swapped program, and readers that could read everything

**What it watches**

* [D3](#d3--sacl-shape-milestone-2-applies-it-discovery-computes-it) SACL shape (milestone 2 applies it, discovery computes it)
* [D13](#d13--the-event-callback-is-c-powershell-only-handles-what-survives-the-filter) The event callback is C#; PowerShell only handles what survives the filter
* [D15](#d15--audited-reads-through-unknown-names-are-alerts) Audited reads through unknown names are alerts
* [D16](#d16--sacl-arming-is-reversible-and-only-touches-our-own-ace) SACL arming is reversible and only touches our own ACE
* [D20](#d20--process-creation-auditing-is-part-of-v10) Process creation auditing is part of v1.0
* [D30](#d30--audit-policy-through-the-win32-api-auditpolexe-only-as-a-fallback) Audit policy through the Win32 API, auditpol.exe only as a fallback
* [D31](#d31--flush-the-security-logs-etw-session-instead-of-waiting-for-its-timer) Flush the Security log's ETW session instead of waiting for its timer
* [D32](#d32--hard-links-and-unlisted-audited-files) Hard links and unlisted audited files
* [D36](#d36--the-live-subscription-never-carries-the-backlog-bounds) The live subscription never carries the backlog bounds
* [D49](#d49--only-a-browser-reading-another-browsers-data-is-a-low-severity-cross-app-read) Only a browser reading another browser's data is a low-severity cross-app read
* [D52](#d52--telegram-started-on-a-copy-of-the-users-session) Telegram started on a copy of the user's session

**How it responds**

* [D21](#d21--freeze-snapshot-then-kill-only-through-held-handles) Freeze, snapshot, then kill, only through held handles
* [D22](#d22--killing-a-parent-barriers-and-the-start-time-check) Killing a parent: barriers and the start-time check
* [D23](#d23--relaunch-watch) Relaunch watch
* [D24](#d24--auto-quarantine-in-armed-mode-on-by-default) Auto-quarantine in Armed mode, on by default
* [D34](#d34--quarantine-through-checked-handles-no-reboot-time-moves) Quarantine through checked handles; no reboot-time moves
* [D50](#d50--resisting-starvation-our-own-priority-the-offenders-siblings-lag-as-a-tamper-signal) Resisting starvation: our own priority, the offender's siblings, lag as a tamper signal

**Network lockdown and restore**

* [D11](#d11--no-txt-restore-token) No .txt restore token
* [D19](#d19--emergency-network-restore-that-needs-no-generated-file) Emergency network restore that needs no generated file
* [D26](#d26--the-restore-shortcut-random-name-elevated-written-safely) The Restore shortcut: random name, elevated, written safely
* [D27](#d27--restore-window-read-first-revert-exactly-what-was-changed) Restore window: read first, revert exactly what was changed
* [D58](#d58-the-restore-window-in-the-look-of-the-setup-window) The Restore window in the look of the setup window
* [D78](#d78-the-open-window-follows-what-happens) The open window follows what happens
* [D79](#d79-what-starts-by-itself-and-since-when) What starts by itself, and since when
* [D80](#d80-actions-for-what-starts-by-itself) Actions for what starts by itself
* [D81](#d81-new-known-and-its-own-the-lists-of-the-autostart-page) New, known and its own: the lists of the Autostart page
* [D59](#d59-further-reads-of-a-program-wait-for-the-response-to-the-first-one) Further reads of a program wait for the response to the first one
* [D60](#d60-a-restart-of-the-watcher-does-not-report-the-same-reads-twice) A restart of the watcher does not report the same reads twice
* [D29](#d29--restore-from-quarantine) Restore from quarantine
* [D40](#d40--the-restore-shortcut-is-called-spycut-chromes-moved-metrics-files) The Restore shortcut is called "SpyCut"; Chrome's moved metrics files
* [D51](#d51--a-lockdown-that-firewall-off-does-not-lift-and-no-silent-unlock) A lockdown that "firewall off" does not lift, and no silent unlock

**Legitimate readers and false positives**

* [D56](#d56--learning-mode-as-built-and-a-length-the-user-chooses) Learning mode as built, and a length the user chooses
* [D43](#d43--rediscovery-keeps-the-system-readers-readers-trusted-for-one-app-only) Rediscovery keeps the system readers; readers trusted for one app only
* [D85](#d85-learning-mode-ends-by-itself) Learning mode ends by itself
* [D86](#d86-an-app-in-a-folder-the-catalog-does-not-know) An app in a folder the catalog does not know
* [D44](#d44--learning-mode-a-supervised-baseline-never-a-blind-one) Learning mode: a supervised baseline, never a blind one
* [D37](#d37--low-severity-reads-are-grouped-per-program-app-not-per-process) Low-severity reads are grouped per (program, app), not per process
* [D48](#d48--reports-about-windows-programs-and-script-hosts-point-at-what-used-them) Reports about Windows programs and script hosts point at what used them

**Did anything leak?**

* [D47](#d47--did-anything-leak-from-traffic-metadata-never-from-decrypted-traffic) "Did anything leak?" from traffic metadata, never from decrypted traffic
* [D61](#d61-network-accounting-as-built) Network accounting as built

**Keeping the tool itself safe**

* [D62](#d62-being-stopped-or-blinded-is-an-alert) Being stopped or blinded is an alert
* [D63](#d63-tampering-with-the-auditing-is-undone-when-it-happens) Tampering with the auditing is undone when it happens
* [D4](#d4--install-folder-layout-and-acl) Install folder layout and ACL
* [D42](#d42--users-may-read-the-install-folder-nobody-else-may-change-it) Users may read the install folder; nobody else may change it
* [D5](#d5--runtime-data-can-never-be-written-into-the-repository) Runtime data can never be written into the repository
* [D6](#d6--per-user-folders-come-from-the-users-hive) Per-user folders come from the user's hive
* [D7](#d7--untrusted-inputs-during-discovery) Untrusted inputs during discovery
* [D8](#d8--bounded-search-for-portable-apps) Bounded search for portable apps
* [D9](#d9--c-core-compiled-once-in-a-child-process) C# core compiled once, in a child process
* [D17](#d17--one-machine-wide-lock-for-configstatecache) One machine-wide lock for config/state/cache
* [D18](#d18--watcher-restarts-crash-hang-and-a-planned-one-every-24-h) Watcher restarts: crash, hang, and a planned one every 24 h
* [D25](#d25--outputs-outside-the-install-folder-are-opt-in-per-process) Outputs outside the install folder are opt-in per process
* [D45](#d45--a-reinstall-never-leaves-the-pc-unwatched) A reinstall never leaves the PC unwatched
* [D54](#d54--a-held-lock-or-a-lost-state-file-never-disables-the-response) A held lock or a lost state file never disables the response
* [D55](#d55--alerts-say-what-happened-and-lost-protection-is-visible) Alerts say what happened, and lost protection is visible

**Reports and the Restore window**

* [D41](#d41--report-copies-live-in-the-install-folder-the-desktop-gets-a-shortcut) Report copies live in the install folder; the Desktop gets a shortcut
* [D39](#d39--reports-go-into-a-spycut-reports-folder-on-the-desktop) Reports go into a "SpyCut reports" folder on the Desktop
* [D38](#d38--logo-generated-icon-branded-restore-shortcut) Logo, generated icon, branded Restore shortcut

**Testing and project process**

* [D10](#d10--default-mode-is-test-until-v10) Default mode is Test until v1.0
* [D12](#d12--tests-use-pester-34-syntax) Tests use Pester 3.4 syntax
* [D35](#d35--review-fixes-in-the-response-path-and-the-watcher) Review fixes in the response path and the watcher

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

*Status: the "none / admin-only" row no longer applies to apps with known signers (D46).*

If none of an app's executables can be trusted, the app is marked `unverifiable` and is
not armed (unless it was armed before, D55). Arming it would make the app's own reads raise alerts. An unknown signer is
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

*Status: users may now read the code, not the data (D42); `user-reports\` was added (D41).*

```
%ProgramData%\SpyCut\
  app\     code copied from the checkout + app\bin\SpyCut.Core.dll
  data\    config.json, state.json, sigcache.json
  logs\    spycut.log (rotated at 5 MB)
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
yet with Smart App Control on: open item for milestone 5.** Probably not a way around it:
in Windows PowerShell 5.1 `Add-Type` without `-OutputAssembly` still runs `csc.exe` and
loads a temporary, unsigned DLL from `%TEMP%`, which Smart App Control is likely to block
just the same. Only the test on a clean install with SAC on will tell.

## D10 — Default mode is `Test` until v1.0

*Status: replaced by D56: a fresh install learns first (or starts in Armed, the user's choice). Test is
still there with `-Mode Test`. The Desktop gets a shortcut to the reports, not the reports themselves (D41).*

Until v1.0 is stabilized, a plain `install.ps1` installs in Test mode: every detection gets a
report (install folder and Desktop) and a message box, but nothing is killed, blocked or
quarantined. `-Mode Armed` is explicit.

## D11 — No `.txt` restore token

Restoring the network through a SACL-watched `.txt` file on the Desktop was rejected:
stealer file-grabbers read `.txt` files from the Desktop, so the malware itself could
restore the network. Restore is an elevated shortcut instead (UAC on the secure desktop,
see D26).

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

In Test mode the process is always resumed, even when verification fails. In Armed mode
`HoldOnVerifyFailure` keeps it suspended and hands it to the responder for the kill.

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

*Status: the mutex was replaced by a lock file in `data\` (D54).*

Install, rediscover (SYSTEM task), the watchdog (SYSTEM task) and the watcher all
read-modify-write files in `data\`. They serialize on the named mutex
`Global\SpyCut.Data`, whose ACL allows only SYSTEM and Administrators. Rediscovery
runs its slow signature checks outside the lock and merges the cache inside it.

## D18 — Watcher restarts: crash, hang, and a planned one every 24 h

*Status: report copies are no longer written to the Desktop itself (D41).*

* The `Watcher` task restarts on failure.
* The watchdog restarts the watcher when its heartbeat is older than 3 minutes, and also
  after 24 h of uptime to contain slow leaks in long-running PowerShell 5.1 processes.
* The heartbeat records working set, private bytes, handles and all counters, so the 48 h
  soak test (milestone 5) can be read straight from it.
* Every mode writes incident reports to `%ProgramData%\SpyCut\reports`, a copy to each
  logged-on user's Desktop and a message box.

## D19 — Emergency network restore that needs no generated file

*Status: extended by D51. The lockdown record is written ended before anything is lifted, our WFP
filters are deleted too, and the `netsh` rule command alone no longer lifts a lockdown.*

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

* every lockdown firewall rule has `Grouping = "SpyCut"` and a name starting with
  `"SpyCut "`, so `netsh advfirewall firewall set rule group="SpyCut" new enable=no`
  lifts the firewall part even with no SpyCut file left;
* `state.json` gets `lockdown = { active, startedUtc, incidentId, disabledAdapters:
  [{ name, interfaceGuid }], profilesTurnedOn: [NET_FW_PROFILE2 values] }` and a top-level
  `hotlist` array. The emergency restore sets `active = false`, `endedUtc`,
  `endedBy = "emergency-restore"` and empties `hotlist`; the watcher and watchdog must treat
  that as a completed restore and never re-apply it.

## D20 — Process creation auditing is part of v1.0

The response needs to know each process's parent, start time and command line, and it
needs to see a killed program being started again. So install turns on *Process Creation*
success auditing (by GUID) and `ProcessCreationIncludeCmdLine_Enabled`, and the watcher
subscribes to 4688 as well as 4663. The previous values are recorded and restored on
uninstall.

* The C# pump keeps a PID → (parent, image, command line, start time) map. It is bounded
  (20 000 entries, trimmed to 90 %). Entries expire after the process exits. At start the
  map is seeded with the processes already running.
* For 4688, `ProcessId` is the **creator**. `ProcessName` is not set, so 4688 gets its own
  XPath branch (D13's shared expression would drop it).
* Detecting browser-launch abuse on 4688 (debugging flags, foreign `--user-data-dir`) stays
  in v1.1. In v1.0, 4688 is used only for the map, enrichment and the relaunch watch (D23).

## D21 — Freeze, snapshot, then kill, only through held handles

The target set is the offender, its descendants (the 4688 map plus a live Toolhelp walk)
and, if it qualifies (D22), its parent.

* Each member is opened once, with suspend, terminate, query and synchronize rights. Its
  start time is compared with the expected one; a mismatch means the PID was reused, and
  that member is dropped. The held handle also keeps the PID from being reused while
  SpyCut works.
* Members are suspended children first, so two processes that restart each other cannot
  do it in between. The snapshot (image, command line, tree, user, session, TCP
  connections) is taken while they are frozen. Then they are terminated through the same
  handles.
* A failure on one member (protected process, access denied) is recorded and the pipeline
  goes on.
* **Signed interpreters are killed, not left frozen.** This covers `powershell.exe`,
  `cmd.exe`, `wscript.exe`, `mshta.exe`, `rundll32.exe`, `python.exe`, `node.exe` and
  similar. "Freeze only" was considered and rejected as the default, for three reasons:
  * any process of the same user can resume a frozen process, so a surviving loader
    undoes it;
  * a frozen process keeps its file handles and locks;
  * killing an interpreter costs little, because the network is cut anyway.

## D22 — Killing a parent: barriers and the start-time check

*Changed by D87: the walk looks through script hosts, and a new file in a folder for administrators counts like a user-writable one.*

A parent is killed only if **all** of these hold:

* it is unsigned or invalidly signed;
* its image is user-writable (by ACL, as in D2);
* it started **before** the child (otherwise its PID was reused by an unrelated process);
* it is not a barrier.

A barrier is any Microsoft-signed image under the Windows folder: `explorer.exe`,
`svchost.exe`, `services.exe`, `WmiPrvSE.exe`, `taskhostw.exe` and so on. It is identified
by path **and** signature, never by name, so a renamed `explorer.exe` in `%TEMP%` is a
suspect, not a barrier. The walk never goes through a barrier and stops after
`MaxAncestorKill` levels (default 1, at most 3, 0 turns it off). If the offender itself is
a barrier, SpyCut only locks the network down.

## D23 — Relaunch watch

After a kill, the image goes on a hotlist: path, size, SHA-256 when known, the surviving
parent and the incident id. The hotlist holds at most 64 entries, one per image. While a
lockdown is active it is saved in `state.json`, so Run keys and logon tasks are caught after
a reboot too. Any restore clears it.

* Every 4688 is matched against the hotlist in the C# callback. A renamed copy is caught
  if it is in a user-writable folder, is not whitelisted and has the same size; it is then
  hashed off the hot path (only up to 64 MB) and compared.
* On a match, the creator decides what happens:
  * an unsigned, user-writable creator is a loader: both are frozen and killed;
  * a barrier creator (Task Scheduler, a service, WMI, Explorer for Run keys) is never
    touched; only the new child is killed, and the report names the mechanism and the
    persistence entry.
* Persistence entries are reported, not deleted or disabled. Quarantine (D24) makes the
  relaunch fail anyway.
* A bare interpreter (no command line) is never hotlisted, since that would kill every
  later `powershell.exe`.
* A relaunch adds to the existing incident and report; it does not raise a new message
  box.

## D24 — Auto-quarantine in Armed mode, on by default

*Changed by D87: also new files under the Windows and Program Files folders.*

*Status: there is no move at the next reboot; the watchdog retries the move instead (D34).*

A quarantined file cannot be started by any task, service, Run key or watchdog. The image
qualifies only if **all** hold:

* it is unsigned or invalidly signed;
* it is user-writable by ACL;
* it is not whitelisted;
* it is not an interpreter or system tool, and not under the Windows or Program Files
  folders.

Signed offenders are never quarantined; they rely on kill + relaunch watch.

* The file is moved to `quarantine\<sha256>.bin` (SYSTEM + Administrators only, Deny
  Execute). Its original ACL and `Zone.Identifier` go into the metadata, so the Restore UI
  (milestone 4) can put it back.
* If it is locked: Deny Execute in place, then a move at the next reboot. If Defender
  already removed it, that is logged.
* Test mode moves nothing; the report says what *would* have been quarantined.
* `-NoQuarantine` turns it off.
* Known gap: DLL side-loading. When a signed exe in a user-writable folder loads a
  malicious DLL, the exe is not eligible, so quarantining stops nothing there.

## D25 — Outputs outside the install folder are opt-in per process

*Status: the watchdog (and rediscovery, when it runs as SYSTEM) now also shows boxes and writes
per-user copies, for system alerts only (D55).*

The response module writes Desktop copies, Application-log entries and **message boxes**
only after the caller turns them on (`Enable-STIncidentOutputs -Desktop -EventLog
-MessageBox`). Only the watcher does that; the watchdog enables only the event log. Tests
and tools that run the incident pipeline therefore never put a real `WTSSendMessage` box
on the developer's screen, nor a report on their Desktop.

## D26 — The Restore shortcut: random name, elevated, written safely

*Status: the default name changed to plain `SpyCut` in D40; the random name is now opt-in.*

At install, a shortcut named from two random words plus two digits (e.g. `Maple Harbor 47`,
built-in word list, system RNG) goes on the Desktop of every user profile. The Desktop is
resolved from the user's own hive. The name is stored in `config.json`, shown once at the end
of install, and changed with `install.ps1 -NewRestoreShortcut`.

* The link starts Windows PowerShell with `Restore.ps1` from the protected install folder.
  The link's run-as-administrator flag is set, so Explorer asks for elevation. `Restore.ps1`
  also relaunches itself elevated if it is started without it.
* The random name only keeps casual scanners from finding it; it is not a security control.
  A program running as the user can rewrite any `.lnk` on that user's Desktop. It could
  equally ask for elevation itself, though. The gate is the UAC prompt on the secure
  desktop, which no program can click.
* Install runs as an administrator and writes into user-owned folders. It skips Desktops
  behind a junction or symbolic link, and replaces an existing file only if it is a plain
  file. The logon task (SYSTEM) re-adds a missing shortcut for logged-on users, writing as
  that user (same impersonated write as the Desktop reports). It never writes as SYSTEM
  into a user folder.
* An update leaves a shortcut alone that is there and right (this one and `SpyCut reports`), so its icon stays where the
  user put it. It is written only if it is missing, or if what it starts, its icon or its run-as-administrator flag
  differ from what this version would write.
* Uninstall removes the recorded links and any `<name>.lnk` on a user Desktop, but only if
  the link really starts SpyCut's `Restore.ps1`.

## D27 — Restore window: read first, revert exactly what was changed

*Status: extended by D51 (the record is written ended first, and the WFP filters are removed) and D54
(restore works without a usable record). The rules below still hold; the window itself was rebuilt in WPF (D58).*

The elevated WinForms window lists alert reports and quarantined files. Every action button
stays disabled until "I have read the report" is ticked.

* **Restore network** disables every enabled SpyCut block rule (the recorded ones and any
  other of the group), re-enables the adapters the lockdown disabled, and turns off the
  firewall profiles it turned on. It then writes the D19 fields to `state.json` (`active =
  false`, `endedUtc`, `endedBy = "restore-ui"`) and empties the relaunch hotlist. The running
  watcher sees the ended lockdown within ~10 s and forgets its in-memory hotlist.
  Quarantine is not touched.
* Unlike the emergency restore, it does **not** switch to Test mode. The user has read the
  report and chosen; a false positive is handled by whitelisting, not by disarming.
* Every decision (restore, false positive, keep offline) is appended to the report (TXT, and
  `restoreDecisions` in the JSON), to `state.json` (`decisions`, last 200), the SpyCut log and
  the Application log (event 1001).
* Report and state contents are untrusted. They are only shown as plain text (control
  characters replaced, no mnemonics) and never executed. "Open report" opens only files in
  the install folder's reports directory, with Notepad.

## D28 — False-positive whitelisting: signer, or a pinned version

A whitelist entry (`config.whitelist.user`) is path + expected signer. The decision uses the
file as it is now (or the quarantined copy), never what the report says:

* **Validly signed:** path + signer. If the folder is user-writable, the user must also type
  the confirmation word.
* **Unsigned:** the filter never trusts an unsigned file in a user-writable folder by path
  alone. So the entry **pins** the exact version: last-write time and size, as the signature
  cache already keys files. A changed file misses the cache, is suspended and re-verified,
  is still unsigned, no longer matches the pin, and is handled as unknown. This always needs
  the typed confirmation word, after a warning that real stealers look exactly like this.
  The SHA-256 is recorded with the entry for the report. Hashing stays off the hot path.
* **Invalid or unverifiable signature:** refused. A broken signature means the file was
  changed after signing.
* The matching signature-cache entry is written together with the config change, under the
  data lock, so the watcher trusts the file without a suspend-verify cycle after its reload.

## D29 — Restore from quarantine

*Status: since D34 there is no reboot-time move to cancel; a "locked" file only gets its original ACL back.*

"False positive" first puts a quarantined file back, then whitelists it, so the pin is taken
from the restored file. A plain network restore leaves quarantine alone.

* Before anything moves, the quarantined file's SHA-256 must match the record, the original
  path must be free, and its folder must exist and not be behind a junction or symbolic link.
  The quarantine path must lie inside the quarantine folder.
* The original ACL is re-applied from the recorded SDDL. The owner too, with
  `SeRestorePrivilege`; otherwise only the access rules. The `Zone.Identifier` stream
  (Mark-of-the-Web) is written back. The record in `state.json` becomes `restored`.
* A "locked" quarantine whose move has not happened yet (no restart since): the file is
  still in place. The original ACL replaces the Deny Execute entry, and the pending move is
  removed from `PendingFileRenameOperations`.
* If any check fails, nothing is whitelisted and the network stays as it is. The window
  says why.

## D30 — Audit policy through the Win32 API, auditpol.exe only as a fallback

The audit subcategories (File System, Process Creation) are read and set with
`AuditQuerySystemPolicy` / `AuditSetSystemPolicy` by GUID (with `SeSecurityPrivilege`).
Parsing `auditpol /r` output turned out to be fragile: on a CI image the output could not be
parsed at all, and a test that treated "unknown" as 0 hid it.

* Setting first clears the subcategory, then sets exactly the requested value, so restore on
  uninstall gives back exactly what was there.
* `auditpol.exe` stays as the fallback when the core is not loaded. Its parser now tolerates
  UTF-16 output, GUIDs without braces, quotes and empty trailing columns.
* Unreadable settings are now an error that includes the raw output, never a silent `$null`.

## D31 — Flush the Security log's ETW session instead of waiting for its timer

Measured in CI, per stage: of about 900 ms from the read to the kill, almost all is the
time between the event's timestamp and its arrival in the watcher's callback. Filtering,
freezing and killing take a few milliseconds, the firewall flip a few dozen. The cause is
outside SpyCut: Security events go through the ETW session `EventLog-Security`, which hands
a buffer to the Event Log service only when it is full or when its flush timer (1 s) fires.

* The watcher calls `ControlTrace(EVENT_TRACE_CONTROL_FLUSH)` on that session every
  `response.securityLogFlushMs` (default 100 ms, 0 turns it off, at most 1000). It is one
  system call that changes no setting, so there is nothing to undo at uninstall and nothing
  needs a reboot.
* If Windows refuses (access denied, no such session), the flusher stops by itself, the
  watcher logs a warning once and the heartbeat shows why. Detection keeps working with the
  default delay.
* Rejected: changing the session's `FlushTimer` / `LogFileMode` under
  `HKLM\SYSTEM\CurrentControlSet\Control\WMI\Autologger\EventLog-Security`. It needs a
  reboot, changes how the system's own security log is written, and a mistake there would
  hurt more than a slow alert.
* Rejected for v1.0: a second, faster sensor (our own real-time ETW session on
  Microsoft-Windows-Kernel-File). It would see every file open on the machine and needs a
  much larger amount of interop code. To be reconsidered if the flush is not enough.
* The delay is reported honestly in the README: the read itself is never prevented; the
  delay decides how much of the rest of the collection and the upload can happen.

## D32 — Hard links and unlisted audited files

A hard link to a credential store shares its SACL and can have any name. Created inside an
armed folder with a name that is not on the folder's list, its reads used to be dropped by
the name filter before the process was even looked at.

* A read of a non-sensitive name in an armed folder is still dropped for the folder's own
  app and the global readers (they touch such files all the time). For anyone else SpyCut
  looks at the file: more than one name, or already gone again, is an alert. The check opens
  the file with `FILE_READ_ATTRIBUTES` only, which the `ReadData` SACLs do not audit.
* An audited file outside every target (a hard link elsewhere, another tool's SACL) is no
  longer silently allowed for every known app: global readers pass, a known app is reported
  as cross-app (low severity), anyone else is an alert, as before.

## D33 — Registry hints from a user's hive do not widen the whitelist

`HKCU\...\App Paths` and per-user `Uninstall` entries are writable by that user. They used to
add `<folder>\*.exe` for any folder, which could whitelist any Microsoft-signed tool as Edge,
or any unsigned binary in an admin-only folder by path.

* A user-hive hint counts only for apps the catalog knows to install per user (their
  `executables` contain `{LocalAppData}`, `{AppData}` or `{UserProfile}`), and only for
  folders inside that user's profile. Machine sources (HKLM, the catalog) are unchanged.
* Kept, documented: trust by signer is per vendor. A vendor-signed binary dropped into a
  per-user app's folder is trusted as that app. Path-only trust of unsigned binaries applies
  only to admin-only folders that come from the catalog or HKLM.
* A user whitelist entry with pins trusts only the pinned versions of an unsigned file,
  also when it lives in an admin-only folder.

## D34 — Quarantine through checked handles; no reboot-time moves

Quarantine (as SYSTEM) and restore (elevated, with `SeRestorePrivilege`) work in folders the
user controls. A folder above the file can be swapped for a junction at any moment, and
`FILE_FLAG_OPEN_REPARSE_POINT` only protects the last path component.

* Every open in the quarantine code checks where the handle really points
  (`GetFinalPathNameByHandle`) and refuses a path that leads elsewhere or to a reparse point.
* Deny Execute (locked file) and every ACL change go through the checked handle
  (`SetSecurityInfo`); the original ACL is read from that handle before the change.
* No `MoveFileEx(MOVEFILE_DELAY_UNTIL_REBOOT)` any more: the Session Manager would follow a
  junction swapped in before the reboot. A locked file keeps Deny Execute in place and the
  watchdog retries the move every 5 minutes with the same checks. Moves scheduled by older
  versions are still cancelled on restore, by a parser that refuses lists it cannot read.
* Restore applies the original ACL and Mark-of-the-Web while the file is still in the
  admin-only quarantine folder, then renames it into a checked, held handle of the original
  folder (held without delete sharing, so it cannot be swapped meanwhile).
* The install folder is not secured if anything inside it is a junction or link (a normal
  user can create `%ProgramData%\SpyCut` before install); `icacls` runs with `/L`.

## D35 — Review fixes in the response path and the watcher

* **Hotlist hash at kill time.** A killed image is hashed (up to 64 MB) right after the kill and
  the lockdown, on the responder thread. Renamed copies are recognised from the first relaunch,
  the hash is in `state.json` before a reboot, and killed parents are covered too. An offender
  that exited before the response is hotlisted as well.
* **One response per offender process.** The claim is keyed by PID and image, carries the
  process start time (a reused PID is a new process), expires after 30 minutes, and all claims
  are cleared when a lockdown ends.
* **Adapter fallback reachable.** The lockdown is always attempted in Armed mode; without
  pre-created rules it fails explicitly and the pipeline disables the adapters, as documented.
  The alert and the report count the adapter fallback as "network off".
* **Cleared Security log.** At start the watcher replays the backlog only if the remembered
  record can still exist. While running it compares the newest record with the last one seen;
  after a clear it renews the subscription and writes a tamper report.
* **Parents frozen with the tree are thawed** if anything goes wrong before they are judged.
* **Quarantine before the slow enrichment.** File facts (hash, signature, Mark-of-the-Web) are
  read first, then the file is quarantined, then the autostart scan and the logon lookup run.
* **Rediscovery** takes the latest user decisions (mode, response options, whitelist) from
  `config.json` under the lock before writing, so a whitelist entry or an emergency switch to
  Test mode made meanwhile is not lost. The watcher writes a heartbeat right after a config
  reload (emergency restore waits for it).
* **ETW flush (D31):** the `EVENT_TRACE_PROPERTIES` buffer is 120 bytes on 32-bit too (the
  struct is 8-byte aligned); `Wnode.Flags = WNODE_FLAG_TRACED_GUID`; normal thread priority;
  one buffer per thread; the session's `EventsLost` and `RealTimeBuffersLost` go into the
  heartbeat, and the field test fails if they grow.

## D36 — The live subscription never carries the backlog bounds

Found in the field test on a real Windows 11: after a watcher restart with a remembered
record (the planned 24 h restart, a reboot, a reinstall), the subscription received process
creations (4688) but **no file reads (4663) at all**. Its 4663 part combined the start-up
backlog bounds (`EventRecordID > N`, `timediff(@SystemTime) <= 600000`) with the
`ProcessName` exclusions. The same query works with an ordinary reader; only the live
subscription went silent. CI never saw it: there the watcher always starts fresh.

* The live subscription always uses the plain query (event IDs and exclusions), the one
  that has worked since milestone 2.
* The backlog since the last run is read with an ordinary reader on its own thread, up to
  the newest record at start; live events up to that record are skipped, so nothing is lost
  and nothing is reported twice. Backlog events younger than 30 s are acted on as live ones.
* After a cleared Security log the live subscription is simply renewed.
* The E2E run restarts the watcher with a remembered record and checks that a read is still
  caught.

## D37 — Low-severity reads are grouped per (program, app), not per process

Found in the field test: a validly signed browser started over and over with a fresh profile
(automation taking headless screenshots) reads the other browser's `Local State` at every
start, the first-run import check. Incidents were keyed by process (PID + start time + image),
so every start got its own Desktop report and message box: several per minute.

* A low-severity incident (a validly signed known app reading another app's data) is keyed by
  the image path and the app whose data was read. The first read opens it as before: report,
  Desktop copy, message box, Application log entry.
* Later reads of the same pair within 24 hours are appended to that incident (event count,
  timeline with the PID of each process). Its report is rewritten in the install folder only:
  no new Desktop file, no new message box, no new log entry.
* The pair and the incident id are kept in `data\lowseen.json`, so this survives the watcher's
  restarts; after 24 hours the pair raises one alert again.
* High-severity incidents are unchanged: still one per process, so a signed program that is
  not whitelisted for the data never hides behind an earlier low-severity incident.

## D38 — Logo, generated icon, branded Restore shortcut

* **Sources are text.** The mark and the lockup are SVG paths in `assets/logo` (precomputed
  intersections of the shield with the cut, no clipPath / mask; the name in outlines from
  Space Grotesk, OFL 1.1, font not committed). `src/LogoGeometry.psd1` holds the same two
  parts as points and Bezier curves. All are generated by `tools/logo/build-logo.py`.
* **The icon is drawn at install, never committed**, like `SpyCut.Core.dll`: the repository
  ships no binaries, and every pixel of the icon comes from readable data. `install.ps1` draws
  `%ProgramData%\SpyCut\spycut.ico` with System.Drawing (16, 20, 24, 32, 40, 48, 64 and 256 px,
  each a PNG; the ICO container is written by hand). Uninstall deletes it with the install
  folder. If drawing fails, the window and the shortcut use a Windows icon.
* **The icon file is readable by Users** (SYSTEM and Administrators full control, Users read,
  not inherited); the install folder itself stays closed. Explorer draws the shortcut's icon as
  the logged-on user: with the folder's SYSTEM + Administrators ACL it could not read the file
  and showed a blank icon. Users open it by its full path (traverse checking is bypassed for
  everyone by default). An icon reveals nothing and cannot be changed by them.
* **Icon shape:** a rounded ink tile (radius 22 %) with the shield on it, paper on top and blue
  below, about 12 % margin. A bare shield on a transparent background disappears on one of the
  taskbar themes; the tile reads on both.
* **Small sizes:** at 20 px and less the cut is 8 units instead of 6, so it stays at least
  1.5 px wide (16 px: 1.7 px; 20 px: 2.1 px; 24 px with the regular cut: 2.0 px). The shield's
  width is rounded to whole pixels and its left and top edges are put on the pixel grid, so
  the straight sides stay crisp. The diagonal itself cannot be pixel-aligned.
* **Colours:** ink `#141414`, paper `#F4F4F2`, blue `#0090FF`; no red. White text on
  `#0090FF` is 3.3:1, below the 4.5:1 minimum, so the Restore window's main button uses
  `#0B6BCB` (5.3:1). A disabled button falls back to the system look, so its grey text stays
  readable. The red / green status line keeps its meaning (network off / not blocked).
* **Restore window:** the icon in the title bar and a small lockup in the header, drawn from
  the same geometry (Space Grotesk if installed, otherwise Segoe UI Semibold; no font is
  installed). Windows PowerShell 5.1 is not DPI aware, so Windows scales the whole window; the
  form declares `AutoScaleMode = Dpi` and the header is drawn from the control's DPI, so it is
  also right if the process ever becomes DPI aware.
* **Restore shortcut gets the SpyCut icon.** Its random name is not a security control: the gate is the UAC prompt on the secure desktop, and any program that reads the
  `.lnk` already sees that it starts SpyCut's `Restore.ps1`. What the icon changes is that a
  person under stress, after an alert, finds the shortcut at a glance. A neutral system icon
  would only hide it from that person.

## D39 — Reports go into a "SpyCut reports" folder on the Desktop

*Status: superseded by D41.*

Report copies moved from loose files on the Desktop into a `SpyCut reports` folder there, so the
Restore shortcut was not lost among them. D41 replaced the folder with a protected per-user folder
in the install directory and a Desktop shortcut to it.

## D40 — The Restore shortcut is called "SpyCut"; Chrome's moved metrics files

**Shortcut name.** The shortcut used to get a random innocuous name ("Maple Harbor 47") so a
stealer scanning the Desktop would not spot it. In use, the owner did not recognise it as
SpyCut's, which defeats its purpose: it is the one thing a person must find after a lockdown.
The name never protected anything (the UAC prompt is the gate; any program reading the `.lnk`
sees what it starts), so the default is now plainly `SpyCut`. The random name stays available
with `install.ps1 -RandomRestoreShortcut` (`-NewRestoreShortcut` picks another one). Install
never replaces a different file of that name on a Desktop: a shortcut of the user's own called
`SpyCut.lnk` is left alone and that Desktop is reported as skipped.

**Chrome's BrowserMetrics.** Field test on Windows 11: Chrome creates `BrowserMetrics-*.pma` in
`User Data` (armed "this folder and files") and then moves it into `User Data\BrowserMetrics`.
The audit entry travels with a moved file, so Chrome's own later reads were audited outside
every target and reported as a cross-app read. The filter now treats a file below the direct
children of an app's own armed folder as that app's data, for that app only; every other
process is judged as before (non-owner: alert; another signed app: cross-app).

## D41 — Report copies live in the install folder; the Desktop gets a shortcut

Replaces the location from D39. A folder on the Desktop appeared only with the first alert,
so after install there was nothing to show where reports would go, and the folder was the
user's to rename, move or replace.

* Install creates, for every user profile, `%ProgramData%\SpyCut\user-reports\<SID>`:
  SYSTEM and Administrators full control, that user read only, inheritance removed. The
  watcher creates it for a profile that appears later; rediscover adds the shortcut for it.
* The Desktop gets a plain (not elevated) shortcut `SpyCut reports` that opens that folder.
  The folders above it stay closed: the user opens it by its full path (traversal is not
  checked for anyone by default; tested with a non-admin account and the Explorer shell).
  Like the Restore shortcut, a different file of that name is never replaced, and uninstall
  removes only shortcuts that open a SpyCut report folder.
* The watcher writes the copies as SYSTEM, directly into a folder only it and administrators
  can change, so no link or junction a user (or a stealer running as the user) creates can
  redirect the write. The impersonated Desktop write is no longer needed for reports.
* The message box names the shortcut and the file. Users cannot delete reports there;
  `uninstall.ps1` removes them (`-KeepReports` keeps them).

## D42 — Users may read the install folder; nobody else may change it

Replaces "the install folder stays closed" from D38 and D41.

**The bug.** The watchdog compared only the root folder with "SYSTEM and Administrators,
nothing else" and repaired it by resetting the whole tree to inherited permissions. Anything
that touched the root (for example Explorer's *Continue* button, which adds the user to a
folder they cannot open) led to that reset, and the reset wiped the permissions set on
purpose below the root: the icon became unreadable again (blank shortcut icon), the
`user-reports\<SID>` folders closed to their users (the `SpyCut reports` shortcut showed
"access denied"), and quarantined files lost their Deny Execute entry. It also raised the
same alert whether the change was harmless or not.

**The layout now** (`Set-STInstallAcl`, checked by `Get-STInstallAclProblems`):

| Path | Access |
|---|---|
| root, `app\`, `spycut.ico`, `user-reports\` | SYSTEM + Administrators full control, Users read and execute (inherited) |
| `data\`, `logs\`, `reports\`, `quarantine\` | SYSTEM + Administrators only, not inherited |
| `user-reports\<SID>\` | SYSTEM + Administrators full control, that user read only, not inherited |
| files in `quarantine\` | their own ACL: Deny Everyone Execute, SYSTEM + Administrators |

* **Why reading is allowed.** The rule that matters (code that runs as SYSTEM must not be
  writable by users) is about writing. Reading the scripts and the compiled DLL gives
  nothing away: the source is public. Opening the root to reading removes the per-file
  exceptions that broke, and a user browsing to the folder is no longer pushed to Explorer's
  *Continue* button.
* **What stays closed and why.** `data\` holds the whitelist and the state of a lockdown,
  `logs\` and `reports\` hold every user's incidents (a shared PC must not show one user
  another's activity), `quarantine\` holds malware.
* **Repair re-applies the whole layout**, not just the root: reset everything below the root
  to inherited except `quarantine\`, then set the closed folders, every `user-reports\<SID>`
  and every quarantined file again. Running it twice gives the same result.
* **Check covers the whole tree** (a few dozen items, well under a second every 5 minutes):
  owner, protection, explicit entries on items that must only inherit, and write rights.
  *Danger* means a principal other than SYSTEM or Administrators (or TrustedInstaller and
  the service accounts) could change something, a closed folder inherits again, or a
  quarantined file can be executed: alert and repair. An extra read-only entry (the
  *Continue* button) is repaired quietly and logged.

## D43 — Rediscovery keeps the system readers; readers trusted for one app only

Findings from a 48 h field test in Test mode on a real Windows 11 PC.

**Rediscovery dropped the system readers.** `rediscover.ps1` re-applied the user's accepted
third-party readers with `accepted = (acceptedReaders contains id)`. That list holds only the
user's third-party choices, so Defender, Windows Search and OneDrive came out as *not accepted*
after the first rediscovery (daily, and at every logon): the watcher's principal count fell
from 11 to 8 and the next watcher start also lost the XPath exclusions for Defender and the
indexer. In Test mode nothing showed; in Armed mode the first Defender scan of a browser
profile would have been treated as a stealer. Both install and rediscovery now go through one
function, `Set-STReaderAcceptance`: system readers always, third-party readers only if accepted.

**A signed tool that reads one app's data by design.** NVIDIA's container service
(`nvcontainer.exe`, Program Files, signed by NVIDIA) reads Steam's `config\loginusers.vdf` and
`config\config.vdf` every night to find the game library. That was a high-severity alert, which
in Armed mode means killing a vendor service and cutting the network every night.

* Considered: a global reader like Defender. Rejected: it would also let the NVIDIA process read
  browser passwords silently, and nothing in its job needs that.
* Considered: treating every validly signed process in an admin-only folder as low severity.
  Rejected for now: it is a much wider policy change (signed LOLBins, signed tools abused by
  loaders) that a single observed case does not justify.
* Chosen: `readers` on the app's catalog entry, `{id, name, executables, signers}`. Discovery
  expands them per app instance; the filter adds them as `appReader` principals with the app's
  id. Such a reader is trusted (path **and** signer, cache miss = suspend → verify → resume) for
  every instance of that app and for nothing else. Reading another app's data is a normal
  alert: it does not get the low-severity "known app reads another app" verdict, which stays
  reserved for the monitored apps themselves.

**Opera's updater runs from `%TEMP%`.** Opera's auto-update starts a signed
`installer.exe` from `%LOCALAPPDATA%\Temp\.opera\<id>\<mangled install path>\installing\`, and
it reads Opera's `Local State`. The pattern `{LocalAppData}\Temp\.opera\*\*\installing\installer.exe`
is now one of Opera's (and Opera GX's) executables. The folder is user-writable, so trust
comes from the Opera signature only, as for the per-user Opera install itself.

## D44 — Learning mode: a supervised baseline, never a blind one

*Status: implemented (0.7.0). D56 has the details that were settled while building it, and makes the length
the user's choice.*

Every PC has legitimate readers the catalog does not know: backup and AV products, sync clients,
password managers, vendor services (see D43), tools installed by the user. A first period after
install that learns them lets Armed mode start with fewer false positives. The obvious version
("whitelist everything that reads during the first days") has one fatal flaw: a stealer already on
the PC, or one that arrives during that period, is learned and then trusted forever. That is worse
than not installing the tool. A one-shot stealer that already ran has exfiltrated anyway, but
loaders, clippers and stealers with persistence come back, and they must never become trusted.

Chosen design (`-Mode Learn`, the default for a fresh install):

* **Unsigned readers are never learned.** An unsigned or invalidly signed image in a user-writable
  folder that reads a credential store gets the full Armed response even while learning: freeze,
  kill, lockdown, quarantine, report. Its report says that it may predate the install.
* **Interpreters are never learned.** `powershell.exe`, `python.exe`, `rundll32.exe` and the like
  also get the full response. What matters is the script they run, and that cannot be pinned.
* **Only validly signed readers become candidates.** They are logged (image, signer, folder ACL,
  which app's data, which files, how often) and not stopped.
* **Nothing is whitelisted without the user.** A review screen in the elevated Restore window lists
  the candidates. Signed images in admin-only folders are pre-selected; signed images in
  user-writable folders are not, and carry a warning. Unsigned images and interpreters only ever get
  in through the false-positive path of D28.
* **Accepted entries are scoped to the app whose data they read**, like the app readers of D43. A
  learned backup tool that later reads another app's data is a normal alert.
* **At least 7 days.** Two days miss weekly backups, monthly tasks and update cycles. The review is
  proposed after 7 days with the last 3 quiet, or after 14 days at the latest. Learn never switches
  to Armed by itself (changed by D85); until the user reviews, unsigned stealers are still stopped.
* **Install-time hygiene:** recommend a Microsoft Defender Offline scan, show recent Defender
  detections, and list unsigned images in user-writable folders that are referenced by an autostart
  entry. Nothing is removed automatically.

Considered and rejected:

* Auto-whitelisting everything seen in the first N days: the poisoning problem above.
* Asking the user not to download anything while learning: users don't comply, and it would make
  the period an unprotected window.
* A mandatory Defender Offline scan before install: the tool cannot verify that it happened.
* Learning tools that read browser cookies by design (cookie export for downloaders, for example):
  their behaviour is identical to a stealer's. Only the user can decide, through the false-positive
  path with a pinned version and an app scope.

`-Mode Test` stays as a report-only mode for evaluation and demos; it learns nothing.

## D45 — A reinstall never leaves the PC unwatched

A reinstall has to stop the running watcher before it replaces the scripts and the core DLL. A test in
a sandbox VM showed what happens when that reinstall then stops half-way: the setup was started a second
time, the second run stopped the watcher and never got to start a new one, and the watchdog skipped its
runs because the install marker (`installing.json`) was fresh. The sample ran with nothing watching.

* **A failed install starts the previous watcher again.** `install.ps1` remembers whether it stopped a
  running watcher; any terminating error after that point removes the marker and starts the Watcher
  task before the script gives up. If the half-replaced files keep the watcher from loading, that is
  logged and the watchdog reports it, which is better than silence.
* **The marker counts only while its installer is alive.** It holds the installer's PID and the time it
  was written; the watchdog skips its run only if that PID still exists and started before the marker
  (otherwise the PID was reused), and never for more than 30 minutes. A closed window or a crash
  therefore costs at most one watchdog interval (5 minutes) instead of 30.
* **No two installs at once.** A second `install.ps1` refuses to run while another one is alive.
* **A plain rerun asks first.** Run with no parameters over a running install of the same version,
  `install.ps1` asks before reinstalling; that case is almost always a second double-click. Any
  parameter (a mode, `-NonInteractive`) means the rerun is meant and it proceeds as before.

The sandbox setup (`tools/sandbox`) does not reinstall at all when SpyCut already runs, and writes a
new small state file every 30 s, because online sandboxes keep files as they are created and miss the
watcher's in-place heartbeat updates. That diagnostics task exists only in the sandbox build.

## D46 — An app with known signers never trusts an unsigned file on its path

The filter used to trust an **unsigned** image on a whitelisted path when no normal user can write to
its folder (Program Files, WindowsApps), because only an administrator could have put it there. That
assumption fails against the stealers this tool targets: they often run as administrator. In a sandbox
run, an infostealer dropped unsigned copies of itself into several folders under Program Files, one of
them in Chrome's `Application` folder. That copy matched Chrome's own executable pattern, so its reads
of Chrome's data would have been allowed silently as "Chrome".

* **If the catalog (or the user's entry) names the expected signers, an unsigned file on that path is
  never trusted**, wherever it lives. It goes through the normal path: suspend, verify, and an alert
  when it is still unsigned. Every executable of the browsers and messengers in the catalog is signed.
* Path-only trust for unsigned files in admin-only folders stays **only for entries without a signer**
  (apps that ship unsigned builds, such as some Chromium and Gecko forks). Those remain exposed to an
  administrator dropping a file into their folder; the README's threat model covers that.
* A user entry for an unsigned tool keeps working through its pinned version (D28), unchanged.
* Discovery reports such a file as `untrusted` instead of `path`, so the install summary shows it.

Measured risk of false positives: on a fresh Windows image with Chrome, Edge and Firefox, the only
unsigned file in an admin-only folder of an app with a listed signer was an uninstaller, which never
reads profile data.

## D47 — "Did anything leak?" from traffic metadata, never from decrypted traffic

*Status: implemented; [D61](#d61-network-accounting-as-built) says what was built differently (finer buckets) and why.*

The read that triggers an alert (4663) is logged after it happened, so the honest question after every
incident is whether the stolen data left the PC before the kill and the lockdown. The report should
answer it with numbers instead of leaving the user to guess.

Chosen design: a **network accounting ring**, in memory only.

* **One real-time ETW session (`SpyCut`)** in the core DLL, always on while the watcher runs:
  `Microsoft-Windows-Kernel-Network` send events (process ID, remote address and port, size; IPv4 and
  IPv6) and `Microsoft-Windows-DNS-Client` queries (process ID, name). No third-party libraries.
* **Aggregated, bounded, not stored.** Each event is added to per-process, per-endpoint one-second
  buckets in a ring that keeps the last 60 seconds. The number of processes and endpoints is capped.
  Nothing is written to disk unless there is an incident.
* **On an incident** the report takes the window of the offender's process tree and splits the bytes
  it sent into: before the first credential read (a C2 check-in, reported as an indicator), after the
  read and before the kill, and before the network block. Destinations come with the DNS names the
  tree resolved, so a server behind a CDN is still named.
* **A one-line verdict**: about zero bytes after the read means theft is unlikely; any real upload
  means the user should assume the data was stolen and follow the checklist.
* **Honest limits**, stated in the report and the README: this is metadata and cannot prove *what* was
  sent; a stealer that injects into another process or hands the upload to an unrelated helper can
  hide it (the report also lists the top other senders in the same window, for context only); ETW can
  drop events under heavy load, and the lost-event count is reported.
* If the ETW session cannot start (for example the system's session limit is reached), the watcher
  logs it and the report says that network accounting was unavailable. Detection and response do not
  depend on it.

Considered and rejected:

* **Recording and decrypting all traffic.** Decrypting TLS for every app needs a local
  man-in-the-middle with our own trusted root certificate. Its private key on disk would let anyone who
  steals it intercept all of the user's HTTPS, which turns a defensive tool into the biggest hole on
  the PC. It also breaks apps with certificate pinning and does not cover QUIC or Telegram's own
  protocol. It would not help anyway: commodity stealers encrypt or pack their log before sending it,
  so the decrypted payload is still an opaque blob. And a buffer of decrypted traffic holds the
  user's fresh cookies, tokens and passwords, which is exactly the kind of credential store this tool
  exists to protect.
* **A full-packet ring with `pktmon` or `netsh trace`.** It cannot filter by process, a minute of
  payloads can reach gigabytes on a fast link, and it holds the same secrets as above.
* **Polling `GetPerTcpConnectionEStats`.** It has to be enabled per connection, it polls, and it misses
  short connections, which is how a stealer uploads.

## D48 — Reports about Windows programs and script hosts point at what used them

Two field-test reports gave misleading advice when the reader was a program that runs whatever it is
told. A test script run by `powershell.exe` got an autostart list with every PowerShell scheduled task on
the PC, SpyCut's own watcher among them, under "remove them", plus "delete the file shown above", that
is, `powershell.exe`. A short-lived tool (`ls.exe` from Git for Windows) had exited before the
report-only snapshot, so the report had no command line and no parent, although the watcher had both
from its 4688 event.

* **Shared image** = any binary under `%SystemRoot%` that only administrators can change, or a validly
  signed script host / LOLBin from the interpreter list. An unsigned `python.exe` in `%TEMP%` is not
  shared: it is the suspect and keeps the normal advice.
* For a shared image the autostart scan matches the **files named on its command line** (absolute local
  paths that exist; the command line is untrusted, so it is only tokenized and tested with
  `File.Exists`, never expanded or run; UNC paths are skipped to stay offline). Without such a file the
  report says the scan was not done instead of listing every task that runs the interpreter.
* The checklist says not to delete the shared image and to remove what ran it (command line, parent).
* Entries whose command references SpyCut's own admin-only folders are never listed.
* A snapshot of a process that already exited is filled from the PID map (4688) when the map entry has
  the same image and started before the audit event; the report says where the data came from. Armed
  mode already did this; report-only mode and the verify path now do too.

## D49 — Only a browser reading another browser's data is a low-severity cross-app read

The low-severity "cross-app" verdict (report, no kill, no lockdown) exists for one legitimate case:
a browser importing another browser's data (Edge's "import from Chrome on each launch", import
wizards). The filter used to grant it to **every** validly signed app in the catalog. A signed
`Discord.exe` reading Chrome's `Login Data`, or `Telegram.exe` reading Discord's token store, was
only reported. That is exactly what a grabber does after patching itself into an app's own code
(Discord's `discord_desktop_core\index.js` is the common case): the process is genuinely signed,
the code it runs is not the vendor's.

* **Cross-app is now limited to a browser (catalog category `browser-*`) reading another browser's
  data**, or an audited file outside every target (a hard link, another tool's SACL), as before.
* A messenger, wallet, game client or VPN client reading any other app's data, and a browser reading
  a non-browser app's data (a messenger's session, a wallet file), get the full response: freeze,
  kill, lockdown. None of these apps reads another app's stores by design.
* Such a process is not suspended for a signature check first: a valid signature would not change
  the verdict.
* Vendor tools that read one app's data by design keep their app-scoped reader entries (D43).

Risk of false positives: an import feature in a non-browser app (a password manager importing from a
browser) is not in the catalog as an app and was never covered by cross-app; it goes through the
user whitelist. (User whitelist entries had no app scope then; since D56 they do.
Until then an entry may read every protected app, and the Restore window says so.)

## D50 — Resisting starvation: our own priority, the offender's siblings, lag as a tamper signal

*Implemented in 1.0* (`src/Core/Starvation.cs`, `src/Core/Siblings.cs`). As built, where it differs from the plan or adds to it:

* **Order.** The offender's tree is frozen first, then the siblings are looked for and frozen, then the kill and the lockdown.
  Signatures, hashes and traffic of the siblings are judged only after the network is cut: until then they are merely held.
* **Siblings of a thief that has already gone** are found, too, through the process map. Reading and exiting at once while another
  program sends is the obvious way to be fast.
* **The same folder is no link if it is a shared one** (Downloads, Desktop, Documents, Temp, the roots of the profile and of
  a drive). Two unrelated programs often lie there side by side. The placeholder address `about:internet`, which private
  browser windows write for every download, is no link either.
* **Every program of Windows counts as a barrier here, script hosts and shells included.** What a developer starts from one PowerShell
  window has nothing else in common. A script that starts two helpers from different folders is therefore not caught this way.
* **Processor time** counts from half a second on, and only above 50 % of one core since the start: every program is busy while it starts.
* Only the sibling itself is killed, not what it has started; by then the network is off. Siblings are not looked for after a
  relaunch or for a program started on a copied session.
* **Late events.** Three in a row over at least half a second, each later than 500 ms, or one later than 2 s, on top of what is normal on this PC
  (100 ms with the flush of the Security log, 1 s without). Not counted: the first minute, the first three minutes after boot, sleep and
  changes of the clock. Late events alone never cut the network, however often they come, because a big update or a game can cause them. They
  do so in Armed mode together with another sign of tampering within 30 minutes, or if a read was just being answered and the
  network is still open. The first report comes without a message box.
* **The outliers of read → block.** One of ten trials once took 523 ms. The time was spent switching the firewall rules on, the second
  layer, while the WFP filters of the first were already in place. Reports now hold both times (`eventToBlockMs`,
  `eventToLockdownMs`). The methods of the response are compiled when the watcher starts, not during the first response.

**The plan.** An attacker can try to widen the window between a credential read and the lockdown without touching
SpyCut directly: saturate the CPU with normal-priority threads, push the watcher out of RAM, or flood
the Security log so the real 4663 waits in a backlog. Meanwhile a sibling process started by the same
loader uploads what was read. Once our WFP filters are in place the kernel enforces them regardless of
load, so the window that matters is the one before the first lockdown.

* **Our own priority, not limits on others.** The watcher runs at high priority class and the response
  thread at time-critical thread priority (never realtime, which can hang the system). The hot path
  keeps a hard minimum working set, so paging pressure does not slow it down. On Windows a ready thread
  of higher priority always preempts a lower one, so normal-priority spinners cannot starve the
  response. The response already runs in the core DLL before any PowerShell code; it stays there.
* **Siblings of the offender, at incident time only.** Other children of the offender's parent (same
  parent process ID and start time, started within about a minute of the offender, unsigned, in a
  user-writable folder by ACL, not whitelisted, not a barrier) are frozen together with the offender
  tree. When the parent is a barrier such as `explorer.exe`, a sibling qualifies only through a link to
  the offender (same folder, same SHA-256, same download origin in `Zone.Identifier`), never by time
  alone. A frozen sibling is killed and quarantined only with an amplifier: it sent traffic in the
  accounting window, it used a lot of CPU time, or it has such a link. Otherwise it stays frozen until
  the response ends and the report lists it. CPU load is an amplifier, never a trigger. The parent is
  never touched beyond the existing ancestor rules.
* **Processing lag is a tamper signal.** The watcher measures, per event, the delay from the event's
  creation time to our callback and the queue wait. Sustained lag above a threshold (default 500 ms)
  is reported as `tamper-starved`. In Armed mode, lag above the threshold while a credential-read
  incident is pending, or close to another tamper signal, locks the network down at once, before the
  backlog is drained, and the report says the lockdown was preventive. We do not try to find out who
  loads the CPU; we react to the symptom on our own side.

Considered and rejected:

* **Capping CPU for unsigned processes with job objects.** Assigning a process to a job races the same
  delayed process-creation event; a signature check at process start is too slow; the cap is bypassed
  by moving the load to signed script hosts, by injection, by disk and paging pressure, or by flooding
  the event log; CPU rate control does not guarantee that our thread is scheduled promptly; and it
  breaks legitimate unsigned software (games, mods, developer tools).
* **Continuous monitoring of "who overloads the CPU".** That is antivirus work, outside a tripwire's
  scope, with constant false positives from compilers, games and rendering.

## D51 — A lockdown that "firewall off" does not lift, and no silent unlock

Turning Windows Firewall off is routine malware preparation. Before this decision a single
`netsh advfirewall set allprofiles state off` (or `reset`, or disabling our rules) lifted a lockdown,
and the watcher and watchdog only logged it ("lifted by hand, left as it is"). Now:

* **Our own WFP filters are the primary layer.** Install creates a persistent WFP provider and sublayer
  (`SpyCut.Core.Wfp`, fixed keys in `WfpIds`), with no filters. A lockdown adds, in one transaction,
  persistent block filters at the ALE connect (outbound) and receive-accept (inbound) layers, IPv4 and
  IPv6, with higher-weight permits for loopback and, with `-KeepRdpFromLan`, inbound TCP/UDP 3389 from
  private and link-local ranges. In our own sublayer the highest-weight match decides, so these permits
  work (unlike an allow rule against a block rule in Windows Firewall). The filters do not depend on
  Windows Firewall: turning profiles off, resetting the firewall or a third-party firewall taking over
  leave them in place, and BFE re-applies persistent filters at boot. The firewall rules (D19 contract)
  stay as the second layer; disabling adapters stays the fallback when neither layer works.
* **No exception for "a human did it".** From inside the PC a person at the keyboard and malware
  running as administrator look the same. While a lockdown is active, the watcher's `LockdownGuard`
  re-applies any undo: our filters, sublayer or provider deleted (WFP change subscription, plus a check
  every second), our rules disabled or deleted and firewall profiles turned off (the firewall's
  operational log, plus the same check), BFE or the firewall service stopped (checked every 250 ms;
  started again, switched back to automatic if it was disabled), disabled adapters turned back on
  (IP interface notifications; disabled again). The re-apply never backs off. The watchdog does the
  same every 5 minutes as the backstop when the watcher itself was stopped, and alerts.
* **The deliberate ways out write the end first.** The Restore window, `emergency-restore` and
  `uninstall.ps1` set `lockdown.active = false`, `endedUtc` and `endedBy` in `state.json` before they
  touch anything. On every change it sees, the guard reads that record and stands down only if it says
  the lockdown ended at or after the guard was armed. A missing or unreadable record, or an older
  restore, keeps the lockdown (the record of a brand-new lockdown may not be written yet). Every
  successful lockdown re-arms the guard with a new "armed since" time. This extends the D19 contract:
  the record may also carry `wfp = true`, and `netsh advfirewall firewall set rule group="SpyCut" new
  enable=no` alone no longer lifts a lockdown; `emergency-restore` deletes the filters by their fixed
  keys with a few lines of P/Invoke of its own, so it still needs no generated file and no DLL.
* **Tell the user every time.** Each attempt is listed in the incident's report (what changed, what was
  re-applied and how fast, processes started in the 10 s before it); from the third, the verdict says
  something keeps trying to reconnect and is likely still active malware. A message box in every
  session at most once per 30 s, saying how many attempts happened since the last one, so a loop
  cannot flood the screen or stall the watcher. Application-log entries follow the same rate.
* **End-to-end tests stay online.** `config.response.lockdownTestNetOnly` (set only by the test
  harness after install, removed by every install, announced at watcher start) scopes the block filters
  and rules to TEST-NET addresses; the harness refuses to run a trial until the watcher confirms it.

Measured on the developer machine without elevation: the marshaled structs have the SDK sizes (200 /
40 bytes on x64), and opening the engine and reading filters work for a standard user.

Not verified yet (VM / CI): no unblocked window at boot with an active lockdown; what stopping BFE does
to filters already in the kernel; whether a policy change re-authorizes established connections at
the ALE layers on current builds (the exfiltration-race test measures it).

Considered and rejected:

* **Deleting adapters or drivers, or "encrypting" the network configuration.** No gain against an
  administrator, and a real risk of leaving the user permanently offline.
* **A restore password.** An administrator attacker never goes through our window; UAC on the secure
  desktop already gates humans.
* **Restore by unplugging and replugging the cable.** Users replug by reflex without reading the
  report, Wi-Fi has no cable, and an administrator can bounce the link in software.
* **Letting a manual undo stand.** It cannot be told apart from malware, and a silent unlock is the
  worst outcome of all: the user believes the network is still blocked.

Honest limit: an attacker with administrator rights who targets SpyCut can still stop the watcher, add
a hard permit filter of their own in a higher-weight sublayer, or run our restore script. This closes
the generic steps and makes every attempt visible; it is not final against a targeted administrator.

## D52 — Telegram started on a copy of the user's session

A copied `tdata` folder logs whoever runs Telegram Desktop on it in as the user. Reading the real `tdata`
is already an alert, but the start on the copy can come later, after the copy has left the audited
folders. Telegram takes its data folder from `-workdir <path>` or, without it, from its own folder when
a `tdata` sits next to it (portable mode). So, for every new process (4688, on a worker thread, never in
the event callback), SpyCut looks at both candidate folders (the program's own folder only outside
`%SystemRoot%`):

* **A copy, not just "another Telegram".** A folder counts only if it is not one of the discovered real
  Telegram folders and its `tdata\key_datas` is byte-identical (SHA-256) to a real one. A separate
  portable Telegram or another account has its own key and is left alone, so a new portable install
  does not raise an alert before the next rediscovery. Program names are not used: a renamed program
  next to the copy is caught the same way.
* **A copy taken for a portable install.** A copy left where the portable-app search looks (for example
  `%TEMP%\x`) is claimed by the next rediscovery as a real folder. Among known folders with the same key,
  the one whose key file was created first is the real session; a start in any other is still a hit.
* **Same response as a credential read**, with the new process as the offender (its launcher only under
  the usual ancestor rules). Because that process is often the user's own, signed Telegram.exe pointed
  at the copy with `-workdir`, a relaunch is matched by its exact command line only, never by the program,
  and a signed program is never quarantined. The report names the copied folder to delete and gives the
  advice that fits a clone of *this* PC's session: terminate this PC's session from the phone (that ends
  the copy too), log in again, then terminate the others.
* **The watcher's own reads are dropped.** Comparing means hashing the real `key_datas`, which carries an
  audit SACL. Audited reads by the watcher's own process ID are counted (`selfReads` in the heartbeat) and
  never evaluated. The hashes are cached by size and write time.

Considered and rejected:

* **Alerting on any `Telegram.exe` outside its install folder, or any `-workdir`.** Legitimate portable
  installs and second accounts would alert; a renamed program would not.
* **Matching by file metadata only (size, write time).** A copy made by reading and writing bytes gets
  new times; only the content is reliable.
* **Starting the real Telegram in the simulator or the end-to-end test.** It would go online with the
  copied session. The tests use a harmless program named Telegram.exe and a dummy key file.

Not covered: a copy used on another PC (nothing local can see that), and a thief who rewrites the copy's
`key_datas` (for example re-encrypting the same local key) so its bytes differ. In both cases the read
of the real `tdata` that made the copy is still the alert.

## D53 — A renamed store, a swapped program, and readers that could read everything

An outside review found four ways around the whitelist. All were real:

* **A credential store under another name.** In an armed folder, a file whose name is not on the list was
  dropped unless it had a second hard link. But a plain rename keeps the audit entry and the file has one
  name: rename `Login Data` to `x.tmp`, read it, rename it back. Now only readers with a **verified**
  signature that may read that folder are dropped without a look. For anyone else SpyCut looks at the
  content: a SQLite database with a credential table, a Chromium key file, a Firefox login file,
  Telegram or LevelDB data and similar make it a read of protected data. So does a file that is gone by
  then, or one its reader keeps locked. The check reads at most 1 MB, and only for the rare events that get
  this far.
* **A program swapped in place.** The signature cache compared timestamp and size, both of which any program
  can set. It now also compares the file ID and the last USN (the NTFS change number), which only NTFS
  itself moves forward. An entry without that stamp (from an older version) is never fresh, so the process
  is suspended and verified as after an update. On a volume without a change journal only the file ID is
  added.
  The pin of an unsigned program (D28) also stores its SHA-256.
* **OneDrive could read everything.** The rule was "any program in OneDrive's folder signed by Microsoft", in
  a user-writable folder. Any Microsoft-signed tool copied there (a script host, a debugger) was
  trusted for every app. The catalog now names the exact executables, and `folders` limits them to what
  OneDrive syncs: Desktop, Documents and the OneDrive folders. A reader whose folder list turns out
  empty reads nothing.
* **Whitelisting a tool that runs anything.** "False positive" accepted `powershell.exe`, `python.exe` or
  `robocopy.exe`, which are validly signed. That trusts every script. The Restore window refuses, and an
  existing entry is ignored with a warning in the log. The original file name in the version resource
  counts too, so a renamed copy is still recognised.

Not closed: a program that is started from a swapped file which is put back **before** the read is verified
as the original. Only the running image would show it. Mapping process images is not worth the hot-path
cost for v1.0; the swap needs write access to the app's folder and is in the README's known gaps.

Considered and rejected: alerting on every unknown name in an armed folder (browsers and their helpers
create such files all day); hashing the image at every event (a 150 MB file takes too long).

## D54 — A held lock or a lost state file never disables the response

* **The lock is a file, not a mutex.** Any program may create `Global\SpyCut.Data` before SpyCut and hold it:
  the report, the state record and the quarantine then failed one after the other. The lock is now
  `data\.lock`, opened without sharing. Only SYSTEM and Administrators can reach that folder, and Windows
  releases it when the holder exits. The emergency restore uses the same file, and carries on without it after
  10 seconds.
* **A report never waits for the lock for good.** If the lock cannot be had, the report is written without it. If
  writing fails, the incident stays marked as unsaved and is retried every second, while the message box,
  the event-log entry and the quarantine go on.
* **A damaged or missing `state.json` is replaced, not fatal.** The damaged file is kept as
  `state.damaged-<time>.json`. The new one is marked `recoveredUtc`, and if SpyCut's block is in place it gets an
  active lockdown record, so the block stays guarded and can be restored. This raises a system alert.
  The list of audit entries that existed before SpyCut is lost with the file: after a recovery, an
  entry identical to ours counts as ours, so uninstall removes it, and uninstall says that the original
  audit settings are unknown.
* **Restore works without a record.** The Restore window offers the restore whenever the block itself is in place.
  Every restore path writes an *ended* record even if there was none, because the lockdown guard (D51)
  treats a missing record as "still wanted".
* **Only the guard decides that a lockdown is over.** The watcher used to stand the guard down as soon as the file had
  no active record. For a moment after a detection that is the normal state (the record is written
  after the block), so a new lockdown could lose its guard. The guard now compares the end time in the file with the
  time it was armed. For the same reason, a response that is still being written does not reopen a lockdown the
  user has just ended.
* **Readers wait out a rewrite.** Files in `data\` and `reports\` are replaced atomically, but for a moment the old name is
  gone and the new one is not there yet. A reader then saw "no file": the alert list missed a report that
  was just being updated. A file now counts as missing only if it is absent twice in a row with no new
  version next to it.
* **A partial lockdown is recorded and guarded**, so what did switch on is also switched off again.

Considered and rejected: keeping the mutex and checking its owner (still lets a program deny it); a backup copy
of `state.json` (the same program that damages one damages both).

## D55 — Alerts say what happened, and lost protection is visible

* **System alerts are shown.** Turned-off auditing, deleted tasks or missing audit entries only produced a file in a
  folder that users cannot open. The alert now also goes to each logged-on user's report folder and to a message
  box, at most one per kind and hour across processes (`data\alert-boxes.json`). The Restore window lists these alerts
  too. Changes that weaken protection without a sign of tampering are worded as such.
* **The texts match the result.** "Theft stopped" appears only if the program was stopped **and** the network blocked.
  In Armed mode, an event that got no response (it happened before the watcher started) says that nothing was
  stopped, not "Test mode". "Stopped again" counts only relaunches that were really killed. If the network
  could not be blocked, the box says to unplug it.
* **Rediscovery does not disarm silently.** A search that runs out of time, or an unsigned file placed over an app's
  program, turned a protected app into "not installed" or "unverifiable", and its audit entries were
  removed. An app that was protected now stays protected while its data is on disk. The summary and the log say
  so, and an app that became unverifiable raises an alert. The price: after an update by a new, unlisted
  publisher the app's own reads are alerts until the catalog is updated.
* **The Telegram advice was wrong.** A stolen `tdata` is a copy of *this PC's* session, so "terminate other
  sessions" leaves the thief logged in. The report now says: end this PC's session from the phone, log in
  again, then end the others.

## D56 — Learning mode as built, and a length the user chooses

D44 is the design. These points were settled while building it:

* **The decision needs a signature, so the reader waits for it.** An unknown reader is suspended (D14), its
  signature is checked, and then it either becomes a candidate and goes on, or gets the full response. If
  the check fails or times out, it is not learnable. Other reads that arrive during the check are
  evaluated afterwards, not lost. Repeated reads of the same data by the same program are grouped.
* **Unsigned means the full response, wherever the file is.** D44 spoke of user-writable folders. An unsigned
  reader in an admin-only folder is not learnable either: there is no publisher to pin the trust to.
* **Never learnable:** script hosts, LOLBins and copy tools (also renamed: the original file name in the version
  resource counts), a catalog app reading another app's data (D49), a file whose name hides what it is
  (D53), a program started on a copied session (D52), relaunches of a killed program.
* **Part of Windows is not pre-selected.** `explorer.exe` or a COM host is signed and in an admin-only folder, but it
  reads files for whoever uses it. Trusting it would let anyone at the keyboard copy the data unnoticed.
  The review shows it unchecked, with that warning.
* **The app scope is stored in the whitelist entry** (`apps`). No list means every app, so older entries keep working; an
  empty list means none. A false positive confirmed in the Restore window gets the scope of its alert too,
  so it no longer opens every protected app. Scopes are merged only for the same publisher or the same
  pinned version.
* **The review checks again.** The file must still exist, be validly signed, and by the same publisher as when it was
  recorded. If a chosen program fails this, the PC is **not** switched to Armed: Armed mode would stop a
  program the user has just approved.
* **Left out is a decision too.** A program left unchecked is not counted as waiting again, unless it reads another
  app's data.
* **A report during learning says that the program may have been here before SpyCut**, and puts the "if
  something was stolen" steps first.

*Status: the Restore window offers 3, 7 and 14 days only (D58); the other lengths stay in `install.ps1 -LearnDays`.*

**Length.** The automatic length of D44 (7 days with the last 3 quiet, at most 14) stays the default. The user can choose 1 to
60 days instead, or skip learning and start in Armed mode: at a first install (a question), with
`install.ps1 -LearnDays` / `-Mode Armed`, or later in the Restore window. A short period may miss a weekly backup, and Armed without
learning means more false positives at the start; the installer says so. Neither weakens the protection:
Learn already stops unsigned programs and scripts, Armed stops more. A chosen length only decides when SpyCut **asks**;
since D85 Armed mode follows by itself.

**Install-time look.** Unsigned programs in user-writable folders that start with Windows, and Defender's detections of the last
30 days, are listed once. Both are read-only and only hints; nothing is stored or removed.

Considered and rejected: letting the period end in Armed by itself (nobody would have looked at the list, so
the first weekly backup afterwards could cut the network; D85 does it after all, with two days of warning); a separate "ask me each time" mode (a box per reader
trains people to click yes, and a stealer's box looks the same).

## D57: A setup window around the scripts, not a second installer

`SpyCut-Setup.exe` lets the user choose in a window what `install.ps1` asks in the console. The rules:

* **No installer logic in the exe.** `install.ps1` and `uninstall.ps1` stay the only code that changes the system. The exe
  gets what it shows from `install.ps1 -Describe` (JSON, read-only), writes the choices to a JSON file, and
  `SetupParams.psm1` turns known names with checked values into parameters. No choice reaches a command line.
* **Unpacked where nobody can swap the scripts.** They run elevated, so `%TEMP%` is out: any program of the
  user could replace a file between unpacking and running. The exe creates a new folder with a random name directly under
  `%ProgramData%`, with an ACL for SYSTEM and Administrators only from the moment it exists, checks owner and
  ACL, and deletes it at the end. The compiler's temporary files go there too. Profiler variables and the
  user's `PSModulePath` are not passed on to the elevated PowerShell, and the exe loads libraries only from System32.
* **WPF with the compiler that is part of Windows.** No packages. WinForms was the first plan; a dark theme there means
  drawing every control by hand. The theme is a choice of two named halves (Dark, Light), not a switch: a
  switch next to "Dark theme" leaves open what "on" means.
* **Fewer choices than the script.** The window offers 3, 7 (preset) and 14 days. Everything from 1 to 60 days and
  the automatic length stay in `install.ps1 -LearnDays`. Three days miss weekly programs;
  that costs false alarms later, not protection.
* **Closing is refused while it works.** Half an install is worse than waiting for a minute.
* **An update cut off halfway still starts.** The new core DLL is on disk about 20 seconds before the new config is, and
  the watcher refuses a DLL whose hash is not in the config. So `install.ps1` writes the new hash into the existing
  config right after the build. The Restore window does not open while an install runs (what it saves would be
  overwritten); it says so, and a second click brings the open window or message to the front instead of adding another.
  If the DLL does not match, the window compiles the sources from the same protected folder, as the watchdog does: the
  way back online must not depend on that file. The watcher stays strict, and the watchdog raises the alert.
* **No exe in the repository, no signature.** `build-installer.ps1` builds from the committed files, after the privacy
  check. Without a certificate SmartScreen may warn; the scripts stay documented as the other way.

Considered and rejected: rewriting the installer in C# (two installers to keep equal); an MSI (needs a
toolset, and custom actions would run the same scripts); reading the answers from the console output.

## D58: The Restore window in the look of the setup window

The window and its dialogs were rebuilt in WPF. What it may do did not change (D27, D28, D56); how it asks did.

* **One look, one source.** Colours and styles are in `src/Theme.xaml`, used by this window and embedded in the setup
  exe, so the two cannot drift apart. The layout is the window's own: name, pages and theme sit in one line
  on top, the whole width belongs to the content.
* **One way out for a stressed user.** With the network off, the first page shows what happened and three steps: open the
  report, tick "I have read the report", restore. The other two choices are below, quieter. The window starts with
  the newest alert of the current lockdown, not the newest of all: a low-severity report written later must not hide the
  reason the network is off. With the network on, Restore and Keep offline are not shown at all.
* **It never says "safe".** Without a lockdown it says what is known: "Your network is not blocked by SpyCut".
* **Data is text, never markup.** The window runs elevated and shows names and paths an attacker chose. XAML is loaded only
  from files in the protected install folder; data goes through the same clean-up as before into text fields, never into
  the caption of a button (where "_" would vanish) and never into something clickable.
* **Questions answer "no" by themselves.** Esc, closing the window and the first focus all mean the careful answer. A
  running restore cannot be interrupted, and a second click does nothing.
* **Slow work off the window's thread.** Restore, whitelisting and the review run in a second runspace, which also reads the
  first data while the window is being built. If it cannot be created, the same functions run on the window's thread.
* **Three learning lengths**, as in the setup window. Another stored length is shown as it is and stays until the user picks one.
* **Behaviour apart from the window.** `RestoreActions.psm1` holds what a click does, `RestoreWindow.psm1` what is on the screen.
  The window can be built with made-up data, without elevation or an install; that is how it is tested.
* **If the window cannot be built**, a plain message box still names the emergency script. The theme is kept in
  `data\window.json`; a missing or damaged file means dark.
* **"About" links to GitHub, but SpyCut stays offline.** A click on the name shows the version and says that SpyCut does not update
  itself. The three addresses are fixed in the code. A browser started by an elevated window would be elevated too, so
  the user's desktop (Explorer) is asked to open the page; if there is none, the address is shown instead.

Considered and rejected: restyling WinForms (every control drawn by hand, twice for two themes); an update check (SpyCut makes
no connections, and the check would tell a server who uses it); starting the browser directly.

## D59: Further reads of a program wait for the response to the first one

A program that read two protected files was killed and the network was cut, but the box and the report said "NOT stopped". The
second read went to the report queue at once, the first one only when its response was finished, so the incident was
opened without a response and the later one was ignored.

* **Waiting is per process and only for the report.** While the response to a process runs, its further reads are parked and queued
  right after it, into the same incident. Freeze, kill and lockdown wait for nothing. At most 1000 reads are parked per
  process; more are only counted.
* **A failed response releases them too**, so a program that really was not stopped is still reported as such.
* **A late response is taken over.** If an incident is already open without one (or with one that did not kill), verdict, actions and
  report are corrected and one more box says what really happened. Never the other way round: "already gone" does not
  replace a kill.

## D60: A restart of the watcher does not report the same reads twice

After a restart the watcher reads the event log again from the last record in the heartbeat. The heartbeat is written every 60 s,
and not at all when the task is ended by force. A reinstall soon after an alert therefore opened a second incident for reads that
were already reported: "No response was run", with a "NOT stopped" box, about a program that had been killed.

* **The reports are the memory.** Before the replay the watcher reads the JSON reports of the last minutes. A replayed event whose
  record id and time are both in one of them is skipped. The time matters: record ids start again at 1 when the Security log is
  cleared. A report lists at most 200 events; later reads of the same process, up to the last one it counted, are covered too.
* **A read that is not in the report yet**, but was made before SpyCut killed that very process (same PID and image, between its start
  and the kill), is added to the existing report: no second box, no second response.
* **The previous watcher's own reads are not a theft.** To recognise a copied Telegram session the watcher reads the real
  `key_datas` itself. It ignores its own reads by PID, but after a restart they carry the PID of the old watcher: they were
  reported as "powershell.exe read Telegram", and if they were younger than 30 s the network was cut again. The heartbeat names the
  old watcher; its reads are skipped if PID, image, account and start time fit, until the log shows a new process with that PID.
* **Everything else is reported as before**, also when it comes from the same program: a new process, or a read that was
  really missed. If a report cannot be read, its events are reported again: twice is better than never.
* **"Reported" is not "stopped".** If the report says the process was not stopped and the event is younger than 30 s, the
  response still runs, into the same report.

Considered and rejected: saving the last record id after every incident (events that were received but still waiting in the queue
would be lost without a report); a separate file of handled records (the reports already hold them).

Known gap: in Test mode, a read in the last second before a forced stop can still get a report of its own.

## D61: Network accounting as built

D47 decided what to record and what never to record. Building it settled the rest:

* **Buckets of 10 ms, not of one second.** The kill comes some 50 ms after the read. With one-second buckets, the bytes sent before
  the read, before the kill and after it would all be in the same bucket, and the split is the whole point. Above a fixed number of
  buckets the ring falls back to one second, so memory stays bounded. An alert keeps its data for up to two minutes; otherwise
  60 seconds are kept. Names from DNS answers are kept for 10 minutes: programs look a name up once and use it for long.
* **Whose traffic counts.** The program, everything it started (also children that have already exited) and a parent that is not
  validly signed. A signed parent, such as the browser a download was opened from, has traffic of its own: it appears only in the
  list of other senders. Process start times are compared, so an earlier process with the same ID is not blamed.
* **The verdict** follows what left the PC after the read. 4 KB or more: assume the data was stolen. Less, but not zero: possible (a
  TLS connection set-up is about that size, and so are a few passwords). Zero: "the theft most likely failed", but **only if the
  count is complete**. If events were lost or late, the program is still running (Test mode), the read is too old, or the program passed data to another
  one on this PC, the report says "unclear". If the session was not running, it says "unknown". A Windows process that
  sends data for others (`svchost.exe`) is always "unclear". Traffic to 127.0.0.1 has not left the PC and is listed separately.
* **Only where there was a read.** For a program started on a copied Telegram session the report shows the numbers without a
  conclusion about theft. Low-severity reports have no such section.
* **The response does not wait for it.** The count is made after the kill and the lockdown and before the message box, so the box can
  say it. A marker event of our own shows when all earlier events have arrived (about 0.1 s, at most 1 s).
* **The session is repaired by the watcher itself.** If another program stops it, it starts again after a few seconds, less often each time it fails.
  A session left over from a killed watcher is replaced at the start, and uninstall stops it. The watchdog only logs
  that it is down; an alert for a blinded sensor comes from the self-tests (D62).
* **DNS names and paths are untrusted text.** Line breaks and invisible characters are replaced, so a name cannot forge a line
  of the report.

Measured in Windows Sandbox: the count matched what a local listener received to the byte, from 100 bytes to 160 MB and also when the sender was
killed in the middle of sending; no event was lost at 116 MB/s.

Known gaps: traffic of WSL, virtual machines and raw sockets is not attributed to a program; a file copied to a network share is sent by the
Windows kernel, not by the program (it appears among the other senders); a stealer that makes another program send its data is not seen.

## D62: Being stopped or blinded is an alert

Until 0.9.0 the watchdog restarted a stopped watcher and wrote a log line. But silence is what malware that knows about
SpyCut would aim for, so SpyCut now treats its own silence as a finding (`src/SelfDefense.psm1`, `src/Core/SelfTest.cs`).

* **A stop needs a reason.** Everything in SpyCut that stops the watcher writes the reason to `state.json` first. When a run is
  over, the watchdog or the next watcher judges it once (whoever comes first): an announced stop, a crash note, or a shutdown in the
  System log explains it; anything else is an alert. A reason counts only if the run really ended then: the last heartbeat may be at
  most 90 s younger than the note, and the note not older than the run.
* **False alarms were the main risk**, so the doubtful cases are decided one by one. Sleep does not count as silence (the age of a
  heartbeat is measured in time awake). A restart is explained by the first shutdown event within 5 minutes of the last sign of life,
  counted from the last resume; a shutdown that was requested earlier may take as long as it likes (updates). No shutdown
  event at all means a power failure. Shutdown with Fast Startup keeps the time since boot, and is recognised by its events. If
  a shutdown has just been requested, the watchdog waits a minute: a real one ends the watchdog, too.
  A watcher killed long before the shutdown is still reported after the next start.
* **Restart first, then ask.** The watchdog starts the watcher again before it collects evidence (process starts from the Security log
  around that time). A frozen process is ended, not resumed: whoever froze it can do so again.
* **The network is not cut for one stop**, because a user can end a process, too. It is cut in Armed mode if the watcher does not
  come back, or if two different signs come within 30 minutes and at least one of them is a stop, a freeze or a blinded sensor. The same
  thing noticed twice within 2 minutes is one sign. Nothing from before the last restore counts, or the network would be
  cut again right after the user got it back. Crashes never count: they are our fault.
* **Self-test of the whole chain.** Checking that the service runs and the policy is on does not show that events arrive. A
  process of our own reads a file with our audit entry, sends a UDP packet to itself on the loopback address and asks for a
  `.localhost` name with "no wire query", which Windows still records. It is recognised by process ID and start time, never by name:
  reads of the test file by anyone are neither an alert nor an exemption for anything else.
  Two misses, then a repair, then a third test decide. A test that could not run (busy PC, sleep), or whose
  events come late, says nothing about the sensors. A sensor that never worked on this PC is reported as such, not as tampering.
* **`config.json` has one writer.** `Save-STConfig` announces the hash in `state.json`, writes an approved copy, then the file. A
  text that was not announced is replaced by the approved one before the watcher loads it. A write of our own that a
  power failure cut off is recognised by the hash of the version before. The first run after an update approves what is there.
* **The status line says when, not whether.** "Sensors verified at 14:32", yellow after an hour, red if something fails. A test
  makes sure that no text of SpyCut claims a clean PC.

Considered and rejected: cutting the network at the first stop (a setting for those who want it); signing `config.json` (the key would
lie on the same PC); a second process that watches the first (two processes can be frozen as easily as one, and it does not see more
than the watchdog); recognising the test process by its name or path (both can be copied).

Known gaps: an administrator who studies SpyCut can fake a heartbeat or an announced change. The signature cache and
`targets.json` are guarded only by the permissions of their folder. After a stop it can take up to 5 minutes until the watchdog
notices. A changed audit policy or a removed audit entry is undone at once since 1.0 (D63). An `emergency-restore.ps1` from before 0.10.0 does not
announce its change of the mode, so the watcher undoes it: use the copy in `%ProgramData%\SpyCut\app`.

## D63: Tampering with the auditing is undone when it happens

Until 0.10.0 only the watchdog repaired a changed audit policy or a removed audit entry, so SpyCut could be blind for up to 5 minutes. The
watcher now also subscribes to the events Windows writes about such changes. Fields and behaviour were checked on build 26100:

| Event | Written when | What SpyCut does |
|---|---|---|
| 4719 | a subcategory of the audit policy changes, on or off | turns *File System* / *Process Creation* success auditing on again if it is off, in the event callback itself; alert |
| 4907 | the audit entries of an object change | puts our entry back if it is gone from a watched file or folder; one alert for all of them after 2 s |
| 1102 | the Security log is cleared | alert; the subscription goes on delivering |

* **The result counts, not who did it.** The plan was to ignore changes by our own processes, recognised by process ID and start time. That
  is not needed: a change that leaves the auditing on raises nothing, whoever made it. So nobody has to be trusted, and install, rediscovery
  and the watchdog raise no alert.
* **A removed audit entry is no sign of an attack by itself.** Installers and repair tools can do it. It is repaired and reported, but it
  kills nothing and does not count for the preventive lockdown. `icacls /reset` and a file being replaced write no 4907. The settings are
  read from the disk before the repair, because a rediscovery may just have given up that file.
* **The record numbers go on after a clear** (build 26100), so the old check "the newest number is smaller than the last one seen" does not
  notice it there. It stays as a fallback for other builds; the two do not report the same clear twice.
* **A loop does not fill the Desktop.** Every change is undone and logged, but reported at once only the first time, then at most every 10
  minutes with the count.
* These events are taken from the live subscription only, not from the replay after a restart: the watchdog and the start of the
  watcher look at the state itself.

Known gap: 4719 and 4907 come from *Audit Policy Change* auditing, which Windows has on by default. SpyCut does not turn that one
on: it is a setting of the PC that the detection does not need. If it is off, also after `auditpol /clear` (which raises the alert about the audit
policy), a removed audit entry is found by the watchdog (5 minutes) or the self-test (20 minutes). 4719 itself came in every test.

## D64: A browser on a copy of your profile is a theft, a throwaway profile is not

*Implemented in 1.1* (`src/Core/Browsers.cs`). Current stealers let the real browser decrypt the cookies: they start it with a
debugging port and ask it. Google Chrome refuses debugging on its default profile folder since version 136, so they copy the profile
first. Other Chromium builds do not have that check. The watcher therefore judges every start of a known browser (event 4688) by the profile it uses:

| Profile | How it is recognised | Response |
|---|---|---|
| a copy of the user's | its `Local State` holds the same encryption key | full, with any suspicious switch or an unsigned launcher; a plain start is only counted |
| the real one | the folder SpyCut found at install, also through a junction or another name | debugging: full if this browser obeys the switch or the launcher is unsigned, otherwise a report. `--headless` or `--load-extension` alone: full for an unsigned launcher, otherwise a report; only a report if the page is just printed (D70) |
| not checkable | a network folder (its files are never opened), or a `Local State` that cannot be read (D70) | debugging: full for an unsigned launcher, otherwise a report |
| a throwaway | a key of its own, or none | counted only |

* **The key decides, not the folder.** The plan was to treat every debugged profile outside the real folder as serious. But a profile with a
  key of its own holds nothing of the user's, and that is what test tools (Puppeteer, Playwright) use all day. A copy with the
  user's key is what a thief needs.
* **The parent never triggers anything.** A click on a link in a messenger starts the browser with an "unexpected" parent. The parent only decides who is stopped.
* **Who is stopped.** A script host is stopped together with everything it started, the browser included. Any other launcher is judged like the parent of every offender: an
  unsigned one in a user-writable folder is stopped too, a signed one is not. The browser is watched for a relaunch by its exact command line only, so the user's own browser still starts.
* `--no-sandbox` alone is ignored: it is common and steals nothing.
* **Copy and start are two programs, often two processes.** Reports within 60 s that belong together name each other. They are not merged into one.

Rejected: reading the command line of running browsers all the time (4688 has it at the start).

## D65: Four more browser signs

* **A port in the user's browser.** Once a second the TCP table is read. A browser on the real profile that listens on a port may have had debugging switched
  on from inside, where no command line shows it: a report. A script host or an unsigned program that connects to that port gets the full response, any other program a report.
* **Event 257 of the browser's elevation service** (Application log): something other than the browser asked it for the cookie key and was
  refused. The event names the program, which gets the full response (while learning, a signed one only a report). But any program can write into that log under any name, so
  this is believed only if the writer is the `elevation_service.exe` in a folder that only administrators can change. Event 256 is ordinary noise.
* **Sysmon event 10**, if Sysmon is installed: an unsigned program or a script host opened a browser with the right to read its memory. Report
  only. SpyCut does not install Sysmon.
* **Browser closed, then its files read:** only a sentence in the report. Users close browsers, too.

Known gaps: debugging switched on inside a running browser without a TCP port (a pipe) is not seen; without Sysmon, memory reading is not seen at all.

## D66: The script goes to quarantine, its host does not; developer mode

A script host (PowerShell, `wscript`, `python`, `node`, ...) is signed and stays. The script it ran is what must not run again. The first file on its
command line that exists, has a script file type and lies in a user-writable folder is moved to quarantine, with the same rules as a program. The command line is
only read, never run. Known gap: a script named without its folder is not found, because the folder it was started from is not known any more. A script can be given back in the Restore window; that does **not** make the host trusted, because then every script would be.

`install.ps1 -DeveloperMode` (off by default, kept on updates, off with `-DeveloperMode:$false`) is for people who
debug their own browser profile at work: that becomes a report at most, and a port or a signed tool connecting to it is not mentioned. A copied profile and unsigned programs are answered in this mode, too.

## D67: No message box for a browser that only looked at another browser's settings

Edge reads Chrome's `Local State` at times without importing anything. That is still reported (low severity), but the message box comes only
when passwords or cookies are read as well. A box about nothing teaches people to click boxes away.

*Version 1.3.6:* the same goes for a file in the other browser's folder that was gone right after the read (Firefox next to Chrome's `Local State`). It may have been a renamed store, so the report says that SpyCut could not look into it. That is
acceptable only because the reader is a known, signed browser; for any other program nothing changes. A credential store found under another name still brings the box, and so does a read of passwords or cookies after any number of quiet ones.

## D68: An icon next to the clock that cannot be closed

*Implemented in 1.1* (`src/Tray/Tray.cs`, `src/Tray.psm1`, `src/Core/TrayKeeper.cs`). It shows at a glance whether SpyCut works, and one click
opens the window after an alert.

* **Green / yellow / red.** Green needs a working self-test (D62), not only a running process. Yellow: test mode, learning finished, sensors not verified yet. Red: network off, an
  alert nobody has looked at (having the window in front counts as looking), or SpyCut not working.
* **Silence is red.** The icon outlives the watcher on purpose. If its status does not change for 150 s it turns red by itself. A missing or damaged status is never green.
* **It has no rights.** It runs as the user, reads one file and starts the same window as the Desktop shortcut; Windows asks for administrator rights as before. Restoring
  the network from the icon without that prompt was rejected: malware running as the user could click it, too.
* **No "Exit".** The watcher starts it in each session where somebody is logged on, and again within about 10 seconds if it is ended (more slowly if it dies at once each time). Where it
  sits is up to the user (changed in D74).
  An ended icon is no sign of tampering, and protection does not depend on it.
* **The status file is public** to the users of the PC, so it holds a light, a title and a sentence, never a program, file or user name.
* **A small program instead of a script:** about 23 MB of memory (PowerShell with a window needs several times that). It is compiled at install like the core and not signed. If
  Windows blocks it (Smart App Control), install says so and goes on without an icon.

Known gap: malware running as the user can end the icon for some seconds, or show a false one of its own. The icon informs; the
reports, message boxes and the Restore window are what counts.

## D69: Recording what one program does

*Implemented in 1.2* (`src/Core/Recorder.cs`, `src/Recording.psm1`, `src/recording-rules.json`, the red dot in the window). The tripwire sees one moment, the read. A recording shows what
a program leaves behind: dropped files, autostart entries, exceptions in Defender, connections.

* **Our own event tracing session, not Procmon.** Its licence does not allow shipping it, and malware looks for it. ETW does not touch the watched program. The session exists only while
  recording, apart from the one for "Did anything leak?", so that a flood in one cannot blind the other.
* **One program tree, not the PC.** Whether a process belongs to it is checked first for every event. A child counts by its parent, also across the administrator prompt.
  So does a program or script the tree wrote and something else started (a task, a service), and the Windows Installer service once the tree used `msiexec`. Each says so (`via`).
* **Counted, not listed.** The same action on the same target is one row in memory; the file is written at the end. Limits: a million rows, or less than 5 GB free.
* **Started by the desktop.** Explorer is asked to open the file, so it has the parent and the rights of a double-click, not the rights of SpyCut's window. A false parent
  process number was rejected: that is an attack technique, and Defender reacts to it. Whoever wants to start the program themselves has 5 minutes for it.
* **Before and after.** Autostart entries, Defender, root certificates, firewall exceptions, audit policy and the hosts file are compared, because such changes are often made by a Windows
  service for the program. What cannot be attributed is reported as "during the recording".
* **Fixed rules, three verdicts.** Red: something malware does and installers hardly ever do. Yellow: both do it, with the reason to judge by. Green says "Nothing suspicious seen during the
  recording", and that this proves nothing. A recording with gaps is never green.
* **It asks again for every program** that the user understands it really runs here. The tripwire is not paused.
* **A restart does not lose it.** The window asks Windows to wait until the recording is saved.
* **Names are taken out of the shared copy** by replacing, not by leaving lines out: the copy must still show what happened. It cannot recognise everything private, and says so.

Known gaps: Store packages (`.msix`) are installed by a service and not followed; nor are drivers, injected code and other services. A malicious administrator can stop the session: the
recording then ends as "ended by something else" and is not green.

## D70: What a review of 1.1 and 1.2 changed

A review of D64 - D69 found places where SpyCut said less than it knew, or trusted a text it should not. The rules that came out of it:

**Recording**

* **A gap is said, and is never green.** The verdict knew only a session that ended early. Now lost or unreadable events, a Security log that was overwritten or could not be read, auditing
  that is off, a setting that could not be compared, and checks cut short for time each give a sentence under "Missing in this recording". "Could not be read" is never taken for "nothing there".
* **What it wrote and ran is looked at while it runs.** Signature and hash were read at the end, when a dropper has long deleted its file. The same goes for scripts, packages and DLLs
  it hands to a tool of Windows, and for an unsigned DLL inside a signed program it brought along. What was gone before SpyCut could look is a finding by itself.
* **The user's browser and Explorer are named, not followed.** An installer that opens a "thank you" page made everything the user did in the browser afterwards part of the recording. A browser
  is still followed if the program brought it along, starts it with switches thieves use or on another profile, or if its command line is not known.
* **A click on the new icon is not "started by something else".** Explorer as the parent is information, a task or a service stays a point to look at.
* **A program can be too short.** A script that ends within milliseconds was reported as "not started". The Security log knows better; then only the settings are compared, and the verdict is yellow.
* **More places where something starts by itself:** `Policies\Explorer\Run`, Active Setup, `AutoRun` of the command window, logon scripts, WMI script consumers, and a component registered for one user in
  place of one of Windows. The last one counts only if Windows has a component of that number, because every second program registers its own.
* **The shared copy** knows moved folders (OneDrive, another drive, a server), short names (`ALICEB~1`), slashes and doubled backslashes. A name is kept only if it matches to its end.
* **Text of the recorded program stays on its own line** in the summary and the window, or it could write findings of its own.

**Sensors, quarantine, icon**

* **A name in an event is never a reason to reach for a server.** Anybody can write event 257 with `\\server\...` in it. SpyCut runs as SYSTEM; opening that path would log on there with the account of the PC.
  Only paths on a drive of this PC are opened, and the program named in an event that is not genuine is not opened at all.
* **"Cannot be read" is not "a throwaway profile".** A locked, huge or unreachable `Local State` is judged like a network folder.
* **"This browser is open already" counts per user.** The open browser of one user does not make the switch of another user harmless.
* **`--headless` with `--print-to-pdf` or `--screenshot`** is a report, also for an unsigned launcher: small tools print pages like that, and no cookie leaves the browser. With
  a debugging or extension switch it stays the full response. Accepted risk: a thief can read a page of a logged-on site from the picture; the report names it.
* **A forged finding does not silence a real one.** Quiet and loud findings have separate 24-hour windows.
* **The icon stays red until somebody has seen the alert.** A reload behind other windows counted as looking. Now the window has to be in front.
* **Names of mutexes prove nothing**, any program can create them. The icon asks whether it really runs already, and the watchdog reads who is recording from a file only administrators can write.
* **Uninstalling gives back the "always show" switch** of the icon, in every user's account (since D74 it is not set any more).

Not changed: relative script names (see D66). Resolving them would need the working folder of a process that is already gone, and guessing could put the wrong file in quarantine.

## D71: What an outside audit changed

An outside audit listed 20 findings. Each was checked against the code; most were right, some were rated too high, and one asked for something decided otherwise before. What came out of it:

**Files whose owner locks SpyCut out**

* **Permissions are no hiding place.** The owner of a file can take SYSTEM out of its permissions without being an administrator. SpyCut then got "access denied" and took the file for harmless: a copied
  password database, a copied Telegram session, the thief's own program. SYSTEM and administrators may read such files the way backup programs do (`SeBackupPrivilege`), and now every check does (`src/Core/AnyFile.cs`).
* **What still cannot be opened is reported,** not called harmless. Files encrypted with EFS stay unreadable.
* **A database log under another name** (SQLite's `-wal`, it holds the newest cookies) is recognised, and Firefox's own one is watched.

**What an elevated script believes**

* **A folder that was waiting.** Every user may create folders in `%ProgramData%`. If `SpyCut` is there before the first install and does not belong to administrators alone, it is moved aside, unread, and a new one is
  created with its final permissions at once. `emergency-restore.ps1` takes neither orders nor scripts from such a folder.
* **The compiler gets a closed temp folder.** It loads what it built from `%TEMP%`, which for an elevated window is the user's own. A patched .NET 4.8 guards against that itself, an older one does not.
* **A user's registry does not send SYSTEM to a server.** Paths of Desktop, AppData and Steam count only on a drive of this PC and not in Windows' folders or another user's profile. Price: with a Desktop redirected to a
  network share the shortcuts go into the local default folder; the icon next to the clock opens the same window.
* **Shortcuts on other people's Desktops** are written and deleted through the opened folder (`src/Core/FolderFile.cs`), so a junction put there between check and write leads nowhere.

**Learning mode**

* More tools of Windows and common copy, pack and upload tools are never learned, and neither is a part of Windows copied into a writable folder: not every one carries its real name inside. Candidates signed by a known
  publisher are still offered: a list can never be complete, which is why the review leaves the decision to a person.

**Lockdown**

* **A restore is recognised by its id, not by the clock.** The guard compared times. With the clock set back during a lockdown it blocked the network again after every restore.
* **Adapters after a lost `state.json`.** If the list of what a lockdown turned off is lost, a restore turns on every physical adapter that is off, and says so. Staying offline without a word is worse than one adapter too many.
* **The network does not wait for a process to end.** Killing waited up to half a second per process before the block. Now 50 ms; the rest is waited for afterwards. The kill still comes first: it takes a
  few milliseconds and stops the upload at once, while the block takes a few dozen.
* **Everything frozen is noted,** also a parent or a sibling that is only held, so that the next watcher wakes it up if this one dies in between.

**Smaller things**

* A program that connects to a browser's debugging port and is gone before the next look at the TCP table is found in the network ring (D61).
* A changed whitelist also changes the event query, without a restart. Two processes that write the same file no longer lose signs of tampering.
* A recording no longer excuses any `chrome.exe` below `AppData\Local` for changing browser files, and a shared copy does not name the company behind `OneDrive - <company>`.
* CI downloads exactly one version of the checkout action and of Pester. The privacy check knows Entra ID accounts, private IPv6 and carrier-grade addresses, and its marker does not excuse values of the PC it runs on.

**Not changed:** certificate revocation is not checked, not even from the cache. The check would need the network at the moment it is cut, and a cache that may or may not know a certificate would give the same program two
answers on two days. Known stolen certificates are the job of Microsoft Defender.

## D72: What an audit of 1.2 changed

*Version 1.2.1.* An audit of version 1.2 listed 20 findings and six notes. Each was checked against the code. Most were right, some only in part, two were rejected, and two proposed fixes would have done harm. What came out of it:

**Nothing outside this PC**

* **One rule for every spelling.** A path in an event or a command line could still make SYSTEM reach for a server (and log on there with the account of the PC): as `-workdir` of a copied Telegram, and as `\\?\UNC\...`, which passed
  a check that only knew `\\server`. Now one function (`AnyFile.IsElsewhere`) knows them all, and the function that opens files refuses such paths by itself, so that a caller that forgets to ask does no harm. Exception:
  the program the user picks for a recording. Price: a program on a network share cannot be whitelisted or learned.
* **The same file under its device name** (`\Device\Mup\...`, `\\.\C:\...`) is recognised as the same file.

**Who is it**

* **Chrome under another name is still Chrome.** A start with a profile or debugging switch is looked up in the version resource of the program. Electron programs take the same switches; their own name there keeps them out.
  WebView2 and the headless shell are known by name. Their throwaway profiles no longer count as "the browser is still open".
* **A relative `-workdir`** is meant from the current folder of the process, so that is asked for first.
* **`conhost.exe program.exe`** starts the program as a child of conhost, where the kill stopped. It now looks behind conhost, and only there: the children of any other protected process (Explorer, for one) are the user's
  programs, and killing those was the proposed fix.

**A file swapped before SpyCut looks**

* The event comes a moment after the read. A thief can rename a protected file, read it, name it back and leave a harmless one under the other name. NTFS notes when a file last changed (change journal), whatever its
  time stamps say: if the file that was read and a protected one of the same app both changed since the read, it is an alert. One alone is everyday life in a profile folder. Accepted risk: an unknown program that reads a file
  in the very milliseconds in which the browser writes that file and its cookies. Only for events that arrive at once, and not on a drive without a change journal.

**Scripts started by an administrator**

* `status.ps1`, `rediscover.ps1`, `uninstall.ps1`, the Restore window started from a download, and the field test ask first whose folder `%ProgramData%\SpyCut` is (D71 did this for the installer and the emergency restore).
  Uninstalling then removes everything outside the folder, believes nothing inside, leaves it there and says so.
* **Closed folders stay closed while their permissions are set again.** For a moment they inherited read access for every user, and a file opened in that moment stays open.

**Reports**

* **Every line of a report is one line.** A command line with a line break could add a section of its own. Characters that turn the direction of text around (`exe.txt` for `txt.exe`) are replaced as well, in the window, too.
* **Two reports in the same second** from watcher and watchdog no longer replace each other: the name is taken by creating the file.
* **The newest report is the one made last,** not the one with the highest local time in its name.
* A full list of learned programs is said, not only cut off. One service whose settings cannot be read no longer hides the autostart entries after it.

**Freeze and resume**

* If the mode changes to Test while a program is held for the check of its signature, it runs again. It stayed frozen until the next restart of the watcher.
* A process number used again no longer brings the picture of the process that had it before.

**Recording rules:** `-ec`, long dashes and `pwsh` are recognised; `curl` is a point to look at, not a sign of malware.

**Not changed**

* **A launcher that cannot be checked gives a report, not a lockdown** (D64, D70). A copied profile with a debugging switch is the full response anyway.
* **A candidate whose check fails is not learnable** (D56). That is on purpose.
* **Known gaps:** a symbolic link on this PC may still point to a server; making one needs administrator rights or Developer Mode. The swap check does not see a protected file that was not put back.

## D73: Everything about the internet in one section

*Version 1.2.2.* The summary of a recording had one line with bytes among "For information". Whether more followed further down could not be seen.

* **One section, INTERNET,** in `summary.txt` and in the window: per server the name, address, port, bytes, first and last time and the programs. Then names only looked up, the own network and
  traffic inside the PC, which used to be left out. It is always there, so "none seen" is an answer. With gaps it says that there may have been more, and "not recorded" is never shown as "none".
* **Warnings stay where they are** (upload, places thieves send data to) and are named again in the section.
* **No content.** The addresses and amounts were recorded before; content still is not. It is nearly always encrypted, and decrypting it needs a root certificate of our own, a
  danger for the whole PC (D61).
* The words behind a port ("HTTPS, normally encrypted") are what the port is used for, not a finding.

## D74: The icon stays where the user puts it

*Version 1.2.2. Changes D68.* The icon switched itself to "always show" every 10 seconds, so it came out from behind the arrow again after every logon, whatever the user did. That is what
unwanted programs do. Now it does not touch the setting: Windows puts it behind the arrow, and the user may drag it out. Cost: a red light is not in view at once. Alerts have a message box
and a report anyway.

An update from 1.1 - 1.2.1 removes the old setting once for every user. Who had dragged the icon out has to do it again: the two cannot be told apart. Explorer reads the setting only when it
starts, so it counts from the next logon on.

**The window's own icon.** It runs inside `powershell.exe`, and the taskbar showed PowerShell's icon. It now names itself to Windows (`SpyCut.Restore`), and the taskbar takes the icon of the window.

## D75: A release for every version, built by GitHub

*Since version 1.2.2.* The setup program had to be built by everybody themselves.

* **The version number decides.** A push to `main` with a version that has no release yet publishes one, tag included, after all tests have passed. Nobody has to remember a
  tag, so no version gets lost. A tag pushed by hand as the trigger was rejected for that reason.
* **What is out there is never replaced.** A version that has a release is left alone; a fix needs a new number.
* **The file that was tested is the file that is published.** One job builds it, installs it on a fresh runner and uninstalls it again. Another one, the only one with write
  access, runs no code of the repository: it compares the hash, has GitHub sign where the file came from, and uploads it.
* **The text comes from `CHANGELOG.md`.** Without a section for the version there is no release.
* **Still no exe in the repository and no code signature.** SmartScreen warns; the release says so.

## D76: SSH private keys

*Version 1.3.0.* Stealers take the `.ssh` folder along: a key opens servers and code repositories, often without a password.

* **The folder is armed, the content decides.** Keys may have any name, so a list of names is not enough. The default names (from the OpenSSH manual, the post-quantum ones included) and `*.ppk` count at once; any
  other file in the folder is looked at (D53), and one that holds a private key counts the same. That is an ordinary read, not a "renamed to hide it". Public keys, certificates, `config` and `known_hosts` are
  dropped: many tools read those. A key made later is covered from the start, because the folder passes the audit entry on.
* **Only in `.ssh`.** A private key found in another watched folder says nothing about that app, so it is still dropped there.
* **Who may read.** The OpenSSH of Windows (`ssh`, `ssh-add`, `ssh-keygen`), and as readers of this data only: Git for Windows, GitHub Desktop, PuTTY, WinSCP, FileZilla, JetBrains IDEs. `scp` and `sftp` of
  OpenSSH are left out: they start `ssh` for the login, so when they open a key themselves, they are copying it. PuTTY's `pscp` and WinSCP log in themselves and have to read it.
  Cost: these could be told to upload a key. They are trusted for nothing else.
* **Git's `ssh.exe` is not signed**, although `git.exe` is. Without an exception every `git push` over SSH would cut the network, and the user could not even allow it (`ssh.exe` runs whatever it is told, D53).
  So three exact files below Program Files are trusted by path. This is the hole that D46 closed for browsers: an administrator can replace them. Accepted here, for SSH keys only.
* **Git installed for one user** has the same unsigned file where any program can swap it. It cannot be trusted, and stopping it would make SpyCut unusable for its owner. So SSH keys are then not watched, and the
  installation says why and what helps. If such a Git comes later, the protection stays on (rediscovery never disarms silently) and the note appears.
* **Not covered:** keys outside `.ssh` and in its subfolders; keys handed to the Windows `ssh-agent` (they are in the registry, encrypted for the user); keys inside WSL; the host keys of an SSH server
  (administrators only). Scripts and tools with an SSH of their own (Python, Node) raise an alert.

## D77: A program is judged by the first look, also after its signature was checked

*Version 1.3.0.* When the signature of a trusted program is not known yet (first start, just updated), it is suspended, checked, and the read is judged again. Two things were wrong there:

* **"Does not matter" counted as "check failed".** If the read was one of the program's own files under another name, the second verdict was *drop*. Only *allowed* was expected, so a genuine program was reported as
  "tampered or wrongly signed" and the network was cut. Found with `ssh-keygen` and a key with a name of its own; a browser right after an update could run into it as well.
* **The file was looked at twice.** Whoever read it could put a harmless file in its place while the signature was being checked. Now each read keeps what the first look found, and the second verdict uses that.
  So accepting *drop* opens no gap: it is only reached by a program whose signature was good, or if the file is not protected any more.

## D78: The open window follows what happens

*Version 1.3.1.* The Restore window read its data when it was opened, after a click that changed something, and when it came to the front and there was a new report. Left open, it said "Your network is not blocked"
while the network was off. A lockdown that ended elsewhere (`emergency-restore`) or another mode never showed.

* **A look every 2 seconds at times and sizes**, not at contents: state, settings, learning log, and the folders of reports and quarantine. Every report is replaced by renaming, which changes the time of the folder, so the
  look costs the same with any number of reports. Only if something differs is the data read. Once a minute it is read in any case: sensors that fall silent change no file.
* **Read in the background, shown when nothing else is going on.** Reading must not swallow a click. While a question is open or something is running, the result waits; a click that needs the background runspace drops
  it, and it is read again afterwards. If reading fails, the window keeps what it shows and the log says so.
* **What the user is doing stays:** the selected alert, the tick, the place in the lists, a field they are copying from.
* **Except when there is something new to read.** If the lockdown has a new alert, or the network has just been cut, the window goes to that alert and takes the tick back: "I have read the report" was said about another one.
* **Seen is still only what was in front of the user.** A refresh behind other windows leaves the icon next to the clock red.
* **Known gap:** an alert that arrives while the question "Turn the network back on?" is open is not shown until it is answered. The message box announces it all the same.

Considered and rejected: a `FileSystemWatcher` (its events come on another thread and may be lost, so the regular look would be needed anyway); letting the watcher signal the window (a new way into an elevated process).

## D79: What starts by itself, and since when

*Version 1.3.2* (`src/Autostart.psm1`, `src/Core/Autostart.cs`, page **Autostart**). Malware that stays needs an entry that starts it. The page shows them all, newest on top (the lists: D81).

* **A saved list at once, a fresh look in the background.** Reading the entries takes seconds, checking some 300 signatures several more when Windows has not cached them. The page opens with `data\autostart.json`; if
  that is older than 5 minutes, a look runs in its own runspace and the page shows how far it is. **Refresh** does the same. Until a look has succeeded since the window was opened, the time and the button are amber: what is on the screen is the past. The signatures are checked by several threads (half the cores, at most 8, low priority).
* **The date is noted, not read.** Windows does not store when an entry was made, only when its whole registry key last changed. So `rediscover.ps1` looks at every logon and once a day and notes new entries. An entry that is
  new since the last look gets the time its key changed if that fits, else the time of the look. The date of the file does not count then: its maker can set it. Only the first look estimates (the older of key and file;
  for a task or a file in a Startup folder the date of that file).
* **An update is not a new entry, another file is.** Version numbers in the command are left out of the comparison. Entries of a user who is logged off, or of a kind that could not be read, keep their date.
  An entry that was turned off or removed and comes back is new.
* **"Signed" only if everything that runs is signed.** The script or DLL counts, not the host. A script host or a tool that is given a command, an address or an encoded script is *Runs a command* and stands with
  the unsigned ones. A program in a Store package counts as signed by its package, but only in `WindowsApps` and if no ordinary user can write there. SpyCut's own tasks are recognised only in the exact form in which it registers them.
* **Only what runs is opened** (since 1.3.4). A task named a password file as an argument and its program was gone, so the look took the first file it found for the program and checked its signature. The watcher saw `powershell.exe` read passwords and ended the setup. A file counts as the program only if the command starts with it; any other needs the ending of something that can run, or has to be named by the entry itself (the DLL of a service).
* **What cannot be judged says so:** *File not found*, *Not checked* (a COM class without a file we can find). Both stand with the unsigned ones. A bare program name that is not in the folders of Windows is not
  checked rather than called missing, because Windows may find it elsewhere.
* **Left out:** drivers (until D84), entries turned off in the Task Manager, the per-logon copies of per-user services. Parts of Windows are hidden behind a button with their number; a search finds them.
* **The list itself changes nothing.** What the user can do about an entry is D80.
* **Recording moved to a red dot in the title bar.** It is an action, not a view of the state. The dot blinks while a recording runs. The window's smallest width is now 960, so that tabs and dot never overlap.

Known gaps: Winlogon, AppInit, IFEO, browser extensions, Office add-ins and other rare places are not listed. An administrator can write `autostart.json`; the page is information, not a sensor.

Considered and rejected: showing only the date of the file (easy to forge, and an old tool can get a new entry); checking signatures while the page opens (up to 15 seconds of a frozen window); trusting an entry
because its first file is signed (the most common trick is a signed host).

## D80: Actions for what starts by itself

*Version 1.3.2* (`src/AutostartActions.psm1`, `src/Core/RunningNow.cs`). The page says what is running right now and lets the user freeze, end, turn off or delete an entry, or open the folder of its file.

* **What is running** is looked up once a second on another thread while the page is open (about 0.1 s of work for some 350 entries). A program is found by its full path, a script by its path on the command line, a bare command only
  if all arguments are the same: otherwise "End" could hit another window of the same tool. Services are asked at the service manager. For a COM class the page says *Not known* instead of guessing.
* **Everything is checked again at the click.** The list may be hours old and its texts may come from an attacker. The signature is verified anew, the processes are looked up anew and touched only through held handles after comparing
  image and start time, and the file is moved through one checked handle (as in every quarantine), so a folder swapped for a link leads nowhere.
* **Not for parts of Windows and not for SpyCut:** one wrong click could leave a PC that does not start, or without protection. The window greys the actions out and says why; the function refuses them by itself, too.
* **Turning off uses the switches of Windows** (`StartupApproved`, the task, the start type of the service), so the user finds them where they are used to. `RunOnce`, policies and WMI have none: the page says so.
* **Delete means quarantine.** End, turn off, move the file away. Unlike the automatic quarantine this also takes signed files, because the user has decided it, after a question that names the file. **Put back** restores file, permissions and
  autostart. Tools that others need, files in the Windows folder and Store apps are not deleted. Files taken away because of an alert do not get this button: their way back is "False positive".
* **Every action is noted** in `state.json`, the SpyCut log and the Application log. The Explorer is opened by the user's own desktop, not with the administrator rights of the window.

Known gaps: a program that another one watches may be started again after "End now" (the page says so; "Delete" stops that); a launcher that starts a differently named program shows as not running, except for the usual
`Update.exe --processStart`.

Considered and rejected: deleting for good (a mistake could not be undone); ending the shared Windows process of a service (it would take others with it).

## D81: New, known and its own: the lists of the Autostart page

*Version 1.3.2* (`src/Autostart.psm1`, `data\autostart-choices.json`). With everything unsigned in one list, the few entries worth a look drown among tools the user has had for years.

* **Every entry is in exactly one list:** SpyCut's own; else *New* if it appeared within the chosen days (1 by default, up to 999), whoever signed it; else *Signed*, *Not signed, but you know it* or *To check*. Listing new ones twice would look
  like two entries. The number on the tab counts every unsigned entry the user has not marked, new ones included. An entry without a known date is not "new", it stays in its list. Hidden parts of Windows stay hidden here, too: Windows makes such tasks every day.
* **"I know this" is a note, not trust.** Nothing outside this page reads it (a test checks that). Otherwise one careless click would let a stealer read passwords; the whitelist has its own, stricter way.
* **It holds for exactly what the user saw:** the SHA-256 over the command and the content of every file that runs. Any change brings the entry back with a note. That also happens with every update; a signer to rely on does not exist here.
  A file that cannot be read cannot be marked, and a file that appears where none was counts as a change.
* **SpyCut's own tasks are recognised by their exact registration** (D79), not by name. A program that calls itself "SpyCut" stays under *To check*.
* **COM classes of Windows packages that are a program** rather than a DLL (the tips and notifications of Windows, for example) are now looked up as well, so they are parts of Windows instead of *Not known*.

Considered and rejected: pinning only path and name (a swapped file would stay hidden); letting "I know this" write to the whitelist.

## D82: An update or uninstall with the SpyCut window open

*Version 1.3.2* (`src/Build-Core.ps1`, `Stop-STRestoreWindow`, `tools/installer/Setup.cs`). The open window has `SpyCut.Core.dll` loaded, and Windows does not delete a loaded file. An update then went on without the compiled file (the watcher compiled it in memory: it protects, but starts later), and an uninstall could stop halfway, with the folder left behind.

* **Update:** the old file is renamed, which Windows allows, and the new one takes its name. The window goes on with the old one until it is closed; the setup says so. The next build deletes the renamed file. Rejected: closing the window, because the user may be reading a report in it.
* **Uninstall:** the window is asked to close, may finish what it is doing for up to ten seconds, and is then ended. It is recognised by the installed `Restore.ps1` on its command line, so no other PowerShell is touched.
* **Notes of the setup:** a note keeps the lines that belong to it (before, "Defender found 14 threats:" ended at the colon), Defender's threats are listed once each with their number and last date, and the text of a technical error is only in the details.

## D83: The maximized window, and the blue frame

*Version 1.3.2* (`src/Core/MaxWindow.cs`, `Set-FocusRing`). The window draws its own frame. Maximized, it covered the screen to the last pixel and beyond, Windows took it for a full-screen program, and a taskbar that hides itself did not come out.

* The place Windows is about to give the maximized window is changed (`WM_WINDOWPOSCHANGING`): the work area of its screen, less two pixels at an edge where a taskbar hides. The size limits of `WM_GETMINMAXINFO` were not used: Windows converts them from the main screen, which goes wrong with screens of different sizes. The setup window uses the same code.
* Measured with the real window on a PC with a hidden taskbar: before, the taskbar stayed away with the mouse at the edge; now it comes out.
* **No border while maximized** (version 1.3.3). A normal window has its border for resizing outside the screen when it is maximized. This one ends where the screen ends, so the border lay under the mouse: at the very top one got hold of the border instead of the title, and the window could not be pulled down. Maximized, the border and the line around the window are gone (`Update-Maximized`; the setup window does the same).
* **A click on the title bar closes "About"** (version 1.3.4). Windows takes clicks there for itself, to move the window, so the veil over it never got them. A strip over the title bar hands them to the window while "About" is open. The edge for resizing stays free.
* **The blue frame around the focused control** is seen only after the Tab key and goes at the next click. WPF shows it whenever the last input was a key, so it kept turning up in normal use. It was not removed altogether: without it, nobody can use the window by keyboard.

## D84: Drivers on the Autostart page

*Version 1.3.3* (`src/Autostart.psm1`, two lists in the window). D79 left drivers out because Windows loads only signed ones. That is not enough of a reason: a driver starts without any other entry, and a common trick of malware is to bring a genuine signed driver with a known hole.

* **Listed:** every driver that is not turned off, also those Windows loads only on demand: that is how programs install theirs. The path is worked out as the kernel does it (`\SystemRoot\`, `\??\`, from the Windows folder on, or none at all).
* **The drivers of Windows itself are only counted** (about 400 on a normal PC). They would bury the rest, and a replaced file no longer has the signature of Windows, so it appears in the list.
* **Two lists, as with programs.** Not signed, file missing or not known: *Drivers, not signed*. So is a signed driver in a folder where every program can write. An installed driver is never there.
* **Maker:** Microsoft signs most drivers of other makers in its own name. The list then shows the company named in the file and says where that comes from. A file that names Microsoft there is not believed: the list then says "Microsoft" and the details name the real signer.
* **No actions but "Open file location" and "I know this".** Without its driver a device, or Windows, may not start any more. It is removed by uninstalling the program it belongs to.
* **First look after an update:** the drivers that are there already get an estimated date, like all entries at the first look, instead of turning up under New together. An update in the driver store (its folder is named after the content) stays the same entry.
* **Limit:** the list shows what is registered at the moment. A driver that is loaded for a minute and removed again is not seen, and neither is one that hides itself. Which signed drivers have holes is not known to SpyCut; Windows has a block list of its own.

## D85: Learning mode ends by itself

*Version 1.3.5* (`src/Learning.psm1`, called by the watcher). Changes D44 and D56, where only the user could switch to Armed mode.

People forget a program that works quietly. Then learning mode stays for good, and in it an unknown program with a valid signature (a stolen certificate, a signed program with a malicious DLL) is only recorded.

* **The length the user chose counts**, from 1 to 60 days, and a new choice in the window counts at once. The 7 to 14 days apply only to the automatic length.
* **Nothing recorded: Armed at once**, with a message. There is nothing to decide. A program left unticked in an earlier review counts as recorded, and so does a signed program that asked a browser for its key, because that is only
  reported while learning (D64).
* **Something recorded: two more days.** The first message names the time of the switch. It is repeated once a day and at logon (at most every 8 hours), and the icon and the window show the time. The two days start when that message was really
  shown, not when the period ended: nobody is switched without a warning, not even a PC whose period ran out long before this version. New programs do not move the time any more.
* **Then Armed, decided or not.** Nothing recorded is trusted by itself: a stealer could be among it. The price is that a forgotten backup program is stopped and cuts the network. The messages say so, and the list can still be reviewed afterwards.
* **Only while somebody is logged on**, so that the message reaches a person. Otherwise the watcher tries again 10 minutes later.
* **Limits:** the period and the two days are calendar time, also while the PC is off. A program that runs less often than the period is not seen and is stopped at its first read.

## D86: An app in a folder the catalog does not know

*Version 1.3.5* (`TargetFilter.MatchProcess`, `Pump.LearnVeto`, `Get-STReadText`). Changes D53 and D56 for files that are gone.

A user reported Yandex Browser as a false alarm, in learning mode. The catalog knew it only in the folder of the user; it was installed in Program Files. Its data was found and armed, the browser itself was a stranger. An ordinary read would have been recorded only. But it read a file of its own that was gone a moment later, which counted as a renamed store.

* **The catalog** has both Program Files folders now, and the entry of the installation. That entry is not confirmed on a real install, and one written by a user counts only inside that user's profile (D7), so the folders matter more.
* **Known by name and publisher.** A program with a file name of the app counts as the app wherever only administrators can change the file and its folder, if a publisher the catalog names for this app signed it. Whoever can put a file there can also put it into the folder the catalog knows. The names are `browserImages` and the exact file names among the `executables`.
  A program of the same name from another publisher is an unknown program, as before. An app without a publisher in the catalog is never recognised this way.
* **Still armed if the program is not found.** Rejected: leaving such data alone. A browser that was uninstalled leaves its passwords behind. The note of the discovery now says what happens; before, it promised a check that did not exist for unknown folders.
* **A file that was gone is no proof.** Learning mode treats it as a read under its own name, but only for a signed program in a folder that only administrators can change. Script hosts and copy tools stay excluded. A hard link, an exchanged file or a credential store under another name still gets the full response. Armed mode did not change.
* **The verdict names the file that was read**, and for one without a protected name also what it may have been. "Tab Lifetime" alone would sound harmless even if it was a renamed `Login Data`.
* **Limit:** an app in an unknown folder that every program can write to, often one on a second drive, is still stopped in Armed mode. There a signature is not enough: a malicious DLL could lie next to the genuine program. The same goes for apps whose catalog entry has only patterns like `*.exe` (Discord, Signal, most wallets).

## D87: The loader behind PowerShell, and new programs in folders for administrators

*Version 1.3.6* (`Responder.AncestorCandidates`, `Responder.RunAncestors`, `NewFile`). Changes D22 and D24.

Both rules assumed that malware runs without administrator rights. Many people click "Yes" when a crack or a fake installer asks.

* **Looking through script hosts.** With `loader.exe -> powershell.exe -> robocopy.exe`, the thief was robocopy and its parent a program of Windows, so the walk ended there. The network was cut, but the loader lived and could go on
  after the restore. The walk now passes script hosts and copy tools (`Policy.RunsAnything`) and `conhost.exe`. A host in between is never judged by itself: it is stopped together with a suspect above it, and left alone if there is none.
  It does not count for `MaxAncestorKill`. The walk still ends at every other program: Explorer, services, the task scheduler, a signed terminal.
* **Not on the relaunch list:** a signed host that was stopped this way. Its command line can be a plain `cmd.exe`, and then the user's next one would be stopped. Its script goes to quarantine like that of a thief (D66).
* **Also when the thief has gone already.** `cmd /c copy` ends before SpyCut can answer. The parents then come from the process-creation events, also through a host that has ended. A gone program that is no script host ends the walk.
* **New in a folder for administrators.** Program Files and Windows spoke for every file in them. Now they do not speak for a file created there in the last 30 days: such an unsigned program is stopped as a loader, and quarantined. Programs that have been there for longer stay as
  protected as before, since many honest tools are unsigned.
* **Never new:** files that belong to Windows (owner TrustedInstaller; an update makes all of them new), Store apps, SpyCut's own folder, and script hosts and copy tools (a freshly installed 7-Zip is the user's, whoever misused it).
* **The price:** a freshly installed, unsigned program that reads protected data, a backup tool for example, is not only stopped but moved away. "False positive" puts it back. An unsigned terminal or automation tool in a user-writable folder is taken for the loader if
  a script started from it reads protected data.
* **Limits:** the creation date can be forged. Siblings (D50) are still only looked for in user-writable folders. A signed loader is not stopped.
* Rejected: judging every unsigned program in Program Files like a new one (too many honest ones); stopping the script host even without a suspect above it (that is the user's own window).
* **The end-to-end test** would have shown SpyCut the CI runner as the loader. `Start-Detached.ps1` cuts that link.

## D88: Shadow copies are no blind spot, except old ones

The documentation listed reads from a Volume Shadow Copy as a way around file auditing. That was an assumption, and it was wrong. The audit entry is stored with the file, so the copy in a snapshot has it, too, and Windows honours it:
`tests/sim/sim-shadow-read.ps1` got event 4663 with the name `\Device\HarddiskVolumeShadowCopy<n>\...`.

* SpyCut cannot match that name to an app, but an audited file under an unknown name is an alert (D15). So no code was needed; a test pins it. The report then shows the device path instead of the name of the app.
* **Still blind:** snapshots made before the install, because the files in them have no audit entry.
* **How it was measured:** on Windows 11, with a request for the attributes, because a real read would have triggered the response. Reading the contents is checked against the same audit entry when the file is opened. It was not measured separately.
* Rejected: alerting on every new shadow copy (backup programs and Windows itself make them), and deleting old snapshots at install (they are the user's restore points).

## D89: Defender took the setup of 1.3.6 for a trojan

*Version 1.3.7.* Defender deleted the `SpyCut-Setup.exe` of release 1.3.6 as soon as it was downloaded: `Trojan:Win32/Wacatac.H!ml`, detection type FastPath. `!ml` is a verdict of a model, not a known pattern.

* **What was measured:** in the second of the first detection Defender fetched an extra signature from its cloud (event 2010) and uploaded the file (event 2050). While that signature was active, new builds of the same commit were not detected, neither
  by a scan nor by the check Windows makes for downloads (`IAttachmentExecute`). The scripts, the C# sources and AMSI gave no finding for 1.3.5 or 1.3.6. So the verdict hangs on that one file, not on a function that was added.
* **Not known:** what made the model decide so. An unsigned program that asks for administrator rights, carries an archive and starts PowerShell looks like a dropper, and every version had that. A later build can be hit again.
* **Decision:** no function is taken back. A new version gives a new file, its properties name the maker and the source code, and the blocked file should be reported to Microsoft as a false alarm (not done yet).
* **Rejected:** telling users to add an exclusion (a thief would ask for the same), and hiding or scrambling the contents of the setup. What should help most in the long run is a code signature.

## Open items

* **DHCP during a lockdown.** The lockdown blocks DHCP too. If a lease runs out during a long lockdown, the PC loses
  its address, and with it a Remote Desktop session kept by `-KeepRdpFromLan`. This follows from the
  filter list and has not been tested on a real network yet.

* **License.** The repository is AGPL-3.0 (see `LICENSE`). Whether to switch to MIT is the
  owner's call; nothing was changed.
* **Edge "import browser data from Chrome on each launch".** The low-severity "signed
  browser reads another browser's store" path exists (no kill, no lockdown). Detecting the
  setting at install, as planned, is not implemented: where it lives on current builds is
  not verified yet.
* **`verified: false` catalog entries.** Paths, save modes and signers for those apps still
  need checking on real installs.
* **What CI covers, and what it does not.** On every push an elevated Windows Server runner
  installs SpyCut in Armed mode, later switches to Learn mode and back through the review, and runs kill, lockdown (rules swapped for TEST-NET-only
  rules), report, quarantine (also locked files and the watchdog's retry), relaunch via a
  loader and via Task Scheduler, restore and uninstall, plus the field test's life cycle in
  Test mode. Not covered there: real traffic being cut, the message box, Desktop reports,
  UAC and the Restore window, Remote Desktop and `-KeepRdpFromLan`, the adapter fallback,
  client Windows 10/11, Defender and Smart App Control, real apps. These are the manual
  tests in `docs/TESTING.md` and the 48 h field test.
* **WhatsApp.** It rotates numbered `nondb_settings*.dat` files, so its items are
  `replaced` (folder SACL + name filter). Which file actually holds the session key on
  current builds is still to be confirmed.
