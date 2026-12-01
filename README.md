# StealerTrap

A Windows tripwire against commodity infostealers (Lumma, RedLine, Vidar, StealC and
similar). It watches the files where browsers, messengers and wallets keep passwords,
cookies and session keys. When a process that isn't the owning app reads them, it kills
that process, cuts the network and leaves a report on your Desktop.

Pure Windows PowerShell 5.1 plus a small C# layer compiled locally. No third-party
modules, no internet access, no telemetry. Every line is readable in this repository.

> **Status: work in progress, milestone 2 of 5 toward v1.0.**
> Detection works: discovery, audit SACLs, the event watcher and the watchdog. It only
> **reports** so far: killing the process, cutting the network, the Desktop report and the
> restore UI are **not implemented yet**. See [Roadmap](#roadmap).

## What it is, and what it isn't

StealerTrap is a **tripwire, not an antivirus**. It complements Microsoft Defender and does
not replace it.

**Designed to catch**

* mass-market stealers running as the normal user, or as admin without being specifically
  aware of this tool;
* someone at the keyboard, or connected over RDP or remote-access software, browsing your
  credential files.

**Honest limits**

* Windows logs a file read (*event 4663*) *after* the read. A native stealer can read
  Chrome's `Local State` and `Login Data` in 50–200 ms. The realistic win is stopping the
  upload and the rest of the collection (Telegram, wallets, cookies), not the first read.
  StealerTrap does **not** promise that nothing gets exfiltrated.
* Out of scope:
  * a targeted attacker with admin rights who disables the tool;
  * raw-disk or Volume Shadow Copy reads, which bypass file auditing;
  * code injected into a running browser (including enabling DevTools from inside
    `chrome.exe`); a v1.1 sensor will give partial coverage;
  * reading browser process memory (only covered if Sysmon is installed, v1.1);
  * kernel-level malware.
* New App-Bound Encryption bypasses keep appearing in commodity stealers. The tool raises
  the cost of stealing; it is not airtight.

## Prior art

The detections are well known in enterprise security. This project packages them for a
**single home PC**: no SIEM, no EDR licence, no dependencies. It also **responds
automatically** (kill plus network cut) instead of only alerting.

| Project | What it does | Difference |
|---|---|---|
| Splunk Security Content: *Non Chrome Process Accessing Chrome Default Dir*, *Credentials from Password Stores Chrome Login Data Access* | Security 4663 on Chrome files, with a process-*name* exclusion list | StealerTrap requires path **and** a valid signature from the expected publisher. A renamed `chrome.exe` in `%TEMP%` does not pass. |
| Elastic: *Potential Cookies Theft via Browser Debugging*, *Access of Stored Browser Credentials* | Alerts on remote-debugging flags and credential-file access | Same signals (the flags arrive in v1.1), plus automatic response |
| Palo Alto Cortex XDR: Credential Gathering Protection | Commercial EDR module | Free, local, auditable |
| scidrow-hunter (hobby project, Python) | Polls every ~5 s for unverified processes holding Chrome / Telegram files with an external connection, then kills them | Event-driven (sub-second target), more apps, cuts the network |

## Install (milestone 2)

Requires Windows 10 22H2+ or Windows 11 and **Windows PowerShell 5.1** (`powershell.exe`,
not PowerShell 7).

See what would be monitored, without changing anything and without elevation (current user
only):

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\install.ps1 -DryRun
```

Install from an elevated prompt, covering all user profiles. It runs in **Test mode**
(report only) by default:

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\install.ps1
```

Check that it works. Run the simulator as your **normal** user (it copies Chrome's
`Login Data` to a temporary folder from `powershell.exe` and deletes the copy again):

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\tests\sim\sim-copy-login-data.ps1
```

Then look at the result from an elevated prompt (watcher counters, recent reports). The
reports are in `%ProgramData%\StealerTrap\reports`:

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\status.ps1
```

Discovery re-runs automatically at logon and daily. To run it by hand after installing a
new app:

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\rediscover.ps1
```

Remove everything (`-KeepReports` keeps alert reports):

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\uninstall.ps1
```

### Emergency: get the network back without the Restore shortcut

If a lockdown was a false positive and the Restore shortcut is missing or broken (or was
never created), double-click **`emergency-restore.cmd`** in the repository folder and
confirm the Windows (UAC) prompt. Or, from an elevated prompt:

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File "$env:ProgramData\StealerTrap\app\emergency-restore.ps1"
```

It works offline and needs only administrator rights. It switches StealerTrap to **Test
mode** first (so the same false positive cannot lock you out again a second later), disables
StealerTrap's firewall block rules, re-enables network adapters the lockdown disabled, and
notes what it did in `%ProgramData%\StealerTrap\reports`. `-KeepProtection` keeps the
current mode. Re-arm later with `install.ps1 -Mode Armed`.

If even the scripts are gone, this one command from an elevated prompt lifts the firewall
part of a lockdown:

```powershell
netsh advfirewall firewall set rule group="StealerTrap" new enable=no
```

When the elevated script runs, it uses the copy in the protected install folder if it can, not
the one in your (user-writable) checkout. Like any admin action, it is only as trustworthy as
the prompt you start it from.

### What install changes on your system

Nothing is hidden, and `uninstall.ps1` undoes all of it:

* **Install folder.** `%ProgramData%\StealerTrap`, accessible only to SYSTEM and
  Administrators. It holds a copy of the scripts, `app\bin\StealerTrap.Core.dll` (compiled
  locally from `src\Core\*.cs`), `data\` (config, state, signature cache, heartbeat), `logs\`
  and `reports\`.
* **Audit policy.** The *File System* subcategory gets *Success* auditing (by GUID, so it
  works on any language). `SCENoApplyLegacyAuditPolicy` is set to 1, so legacy category
  policy cannot override it. The previous values are restored on uninstall.
* **Audit SACLs.** "Everyone, ReadData, Success" goes on the discovered files, or on their
  folders as inherit-only (see [docs/TARGETS.md](docs/TARGETS.md)). Only StealerTrap's own
  entry is ever removed.
* **Security log size.** Only if you agree at install: raised to 256 MB, restored on
  uninstall.
* **Scheduled tasks** in the folder `\StealerTrap`, all running as SYSTEM:
  * `Watcher`: at boot, restarted on failure;
  * `Watchdog`: every 5 minutes;
  * `Rediscover`: at logon and daily.

Later milestones add, and list here:

* pre-created, disabled firewall block rules;
* command-line logging for process creation (v1.1);
* a Desktop shortcut for restoring the network.

### How detection works

1. Windows writes Security event 4663 when a process reads an audited file.
2. The watcher subscribes to those events through a small C# shim. It filters every event
   inside the callback in microseconds:
   * the owning app (path **and** a valid signature from the expected publisher, checked
     against a cache) is dropped;
   * so are Defender, Windows Search, OneDrive and backup/AV tools you confirmed at install;
   * everything else is an alert.
3. **App updated?** A whitelisted path whose binary changed (new timestamp or size) has no
   valid cache entry yet. StealerTrap **suspends** that process, verifies its signature
   offline within 10 s, then resumes it, so updates don't raise false alerts. If the
   signature is wrong or the check times out, it reports. A file-system watcher also
   pre-verifies new versions as soon as an updater writes them.
4. A validly signed *other* known app reading the data (for example Edge importing from
   Chrome) is reported with low severity, never as a full alert.
5. The watchdog re-applies:
   * SACLs that apps drop when they rewrite a file;
   * the audit policy and the tasks.

   It writes a tamper report when something was removed, and restarts the watcher if its
   heartbeat stops. It also restarts the watcher every 24 h as a precaution.

### What it looks for

The catalog is data-driven ([`src/targets.json`](src/targets.json), schema in
[docs/TARGETS.md](docs/TARGETS.md)):

* **Chromium browsers:** Chrome, Edge, Brave, Opera, Opera GX, Vivaldi, Yandex, Chromium.
  Monitored: `Local State`, `Login Data`, cookies, `Web Data`, wallet extensions
  (MetaMask, Phantom, …).
* **Gecko browsers:** Firefox, LibreWolf, Waterfox.
* **Messengers:** Telegram (installer, portable, Store), WhatsApp, Discord, Signal.
* **Wallets:** Exodus, Electrum, Atomic, Armory, Bitcoin Core.
* **Other:** Steam, FileZilla, OpenVPN and WireGuard configs.

Discovery runs for every local profile. It resolves each user's real folders from that
user's registry, so OneDrive and GPO redirection work, and it never uses a hardcoded drive
or name. It verifies every legitimate executable offline (embedded or catalog signature)
and caches the result.

## Roadmap

| Milestone | Content | State |
|---|---|---|
| 0 | Repo skeleton, privacy leak guard, CI | done |
| 1 | Discovery, signature cache, `config.json`, install summary | done |
| 2 | SACL arming, persistent event watcher (C# shim), suspend-verify-resume, watchdog, `-Mode Test` | **done** |
| 3 | Kill, firewall lockdown via pre-created rules, RDP safety, Desktop report, alert message box | next |
| 4 | Restore shortcut + UI, false-positive whitelisting | |
| 5 | Full test suite, measurements table, demo GIF, `v1.0` | |
| v1.1 | Browser-launch abuse (Chrome 136+ CDP chain), browser listening on TCP, Chrome event 257, decoys, quarantine, Sysmon | |

Design decisions and their reasons are in [docs/DECISIONS.md](docs/DECISIONS.md).

## Development

* Tests: `Invoke-Pester -Path tests` (Pester 3.4, which ships with Windows, is enough).
  Tests that change the system (SACLs, audit policy, the Security-log end-to-end test) run
  only elevated **and** with `STEALERTRAP_E2E=1`. CI sets this on its throw-away runner.
* Foreground watcher for debugging (elevated, with the `Watcher` task stopped):
  `Watcher.ps1 -Console` in `%ProgramData%\StealerTrap\app\src`.
* Privacy: this repository must never contain data from a developer's machine. Read
  [CONTRIBUTING.md](CONTRIBUTING.md) before your first commit.

## License

See [LICENSE](LICENSE).
