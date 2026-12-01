# StealerTrap

A Windows tripwire against commodity infostealers (Lumma, RedLine, Vidar, StealC and
similar). It watches the files where browsers, messengers and wallets keep passwords,
cookies and session keys. When a process that isn't the owning app reads them, it kills
that process, cuts the network and leaves a report on your Desktop.

Pure Windows PowerShell 5.1 plus a small C# layer compiled locally. No third-party
modules, no internet access, no telemetry. Every line is readable in this repository.

> **Status: work in progress, milestone 1 of 5 toward v1.0.**
> Discovery, signature verification and configuration work. Monitoring, response and
> restore are **not implemented yet**: installing today changes nothing on the system
> except creating `%ProgramData%\StealerTrap`. See [Roadmap](#roadmap).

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

## Install (milestone 1)

Requires Windows 10 22H2+ or Windows 11 and **Windows PowerShell 5.1** (`powershell.exe`,
not PowerShell 7).

See what would be monitored, without changing anything and without elevation (current user
only):

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\install.ps1 -DryRun
```

Install from an elevated prompt, covering all user profiles:

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\install.ps1
```

Re-run discovery after installing new apps (milestone 2 schedules this at logon and daily):

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\rediscover.ps1
```

Remove everything (`-KeepReports` keeps alert reports):

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\uninstall.ps1
```

### What install changes on your system

Nothing is hidden. Milestone 1 changes **only** this:

* it creates `%ProgramData%\StealerTrap`, accessible only to SYSTEM and Administrators;
* it copies the scripts there and compiles `app\bin\StealerTrap.Core.dll` from
  `src\Core\*.cs`;
* it writes `data\config.json` (what was found) and `data\sigcache.json` (signature
  results).

Later milestones will add the following, each listed here when it ships and each undone by
`uninstall.ps1`:

* audit policy (File System, Process Creation);
* command-line logging for process creation;
* audit SACLs on the monitored files;
* the scheduled tasks for the watcher and watchdog;
* pre-created, disabled firewall block rules;
* a larger Security log, only with your consent;
* a Desktop shortcut for restoring the network.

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
| 1 | Discovery, signature cache, `config.json`, install summary | **done** |
| 2 | SACL arming, persistent event watcher (C# shim), suspend-verify-resume, watchdog, `-Mode Test` | next |
| 3 | Kill, firewall lockdown via pre-created rules, RDP safety, Desktop report, alert message box | |
| 4 | Restore shortcut + UI, false-positive whitelisting | |
| 5 | Full test suite, measurements table, demo GIF, `v1.0` | |
| v1.1 | Browser-launch abuse (Chrome 136+ CDP chain), browser listening on TCP, Chrome event 257, decoys, quarantine, Sysmon | |

Design decisions and their reasons are in [docs/DECISIONS.md](docs/DECISIONS.md).

## Development

* Tests: `Invoke-Pester -Path tests` (Pester 3.4, which ships with Windows, is enough).
* Privacy: this repository must never contain data from a developer's machine. Read
  [CONTRIBUTING.md](CONTRIBUTING.md) before your first commit.

## License

See [LICENSE](LICENSE).
