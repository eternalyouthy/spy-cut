<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/logo/spycut-lockup-dark.svg">
    <img src="assets/logo/spycut-lockup.svg" alt="SpyCut" width="240">
  </picture>
</p>

# SpyCut

A Windows tripwire against commodity infostealers (Lumma, RedLine, Vidar, StealC and
similar). It watches the files where browsers, messengers and wallets keep passwords,
cookies and session keys, and your SSH keys. When a process that isn't the owning app reads them, it kills
that process, cuts the network and leaves a report you open with the `SpyCut reports` shortcut on your Desktop.

Pure Windows PowerShell 5.1 plus a small C# layer compiled locally. No third-party
modules, no internet access, no telemetry. Every line is readable in this repository.

> **Status: version 1.3.4. All planned functions are there and in daily use on real PCs; the **Autostart** page is new.**
> It runs on the developer's own Windows 11 PC and on those of friends. On the developer's PC, version 1.2.2 has been in
> normal use for 4 days without a single false alarm; before that, a 48 h field test of an early version found the
> false alarms that have been fixed since.
>
> A first install starts in [learning mode](#learning-mode) (or in Armed mode, if you
> choose so): **unknown unsigned programs and scripts are killed and the network is cut from the
> first minute.** To only watch, install with `-Mode Test`.
> CI runs a full cycle (install, kill, lockdown, report with the leak check, quarantine, restore, learning and its
> review, uninstall) elevated on a fresh Windows Server runner on every push. There the block rules
> are swapped for rules that block only a test network, and the parts that need a desktop do not run. Of those, the real
> network cut, the message box, the reports and the Restore window with its UAC prompt have been used on a real PC. Still
> to be tested by hand: Remote Desktop, the adapter fallback, a restart during a lockdown. See [Roadmap](#roadmap).

## What it is, and what it isn't

SpyCut is a **tripwire, not an antivirus**. It complements Microsoft Defender and does
not replace it.

**Designed to catch**

* mass-market stealers running as the normal user, or as admin without being specifically
  aware of this tool;
* a trusted app that was taken over: see [A hijacked app gets no further](#a-hijacked-app-gets-no-further);
* someone at the keyboard, or connected over RDP or remote-access software, browsing your
  credential files.

**Honest limits**

* Windows logs a file read (*event 4663*) when the file is opened, and SpyCut sees it only
  after that; the read itself is never prevented. A native stealer can read Chrome's
  `Local State` and `Login Data` in 50–200 ms. The realistic win is stopping the
  upload and the rest of the collection (Telegram, wallets, cookies), not the first read.
  SpyCut does **not** promise that nothing gets exfiltrated.
* Out of scope:
  * a targeted attacker with admin rights who disables the tool;
  * raw-disk or Volume Shadow Copy reads, which bypass file auditing;
  * code injected into a running browser (including enabling DevTools from inside
    `chrome.exe`), except that SpyCut reports a browser that opens a local port;
  * reading browser process memory (reported only if you have Sysmon installed);
  * kernel-level malware.
* New App-Bound Encryption bypasses keep appearing in commodity stealers. The tool raises
  the cost of stealing; it is not airtight.
* Known gaps of the current design:
  * **A program swapped and put back.** Between signature checks SpyCut recognises a trusted
    file by path, timestamp, size, file ID and the NTFS change number, so an overwritten
    program is checked again. (On a drive without a change journal there is no such number.) But if malware swaps an app in a user-writable folder (Telegram,
    Discord), starts it and puts the original back before the read, SpyCut checks the original.
  * **Late events are only reported.** If the watcher was not running (it was killed; the
    watchdog restarts it within 5 minutes), reads from that time, and any event older than 30
    seconds, get a report and a message box, but no kill and no lockdown.
  * **New profiles and apps** (a new browser profile, a newly installed messenger) are watched
    only after the next rediscovery: at logon, daily, or when you run `rediscover.ps1`.
  * **Learning mode does not stop signed programs.** While learning, an unknown program with a valid
    signature is only recorded, even if its certificate was stolen. Armed mode stops it.
  * **Programs you whitelisted before version 0.7.0 may read every protected app.** Newer entries are
    limited to the apps the program was recorded or reported for.
  * **SSH keys** are watched only directly in `.ssh`, not in its subfolders, elsewhere, in WSL or in the Windows `ssh-agent`. If Git is installed
    only for you (`AppData`, Scoop), they are **not watched at all**: that Git's `ssh.exe` is unsigned and could be swapped, so SpyCut could not tell it from a
    thief. Install Git for all users, then run `rediscover.ps1`. The unsigned `ssh.exe` in Program Files is trusted by its path
    ([D76](docs/DECISIONS.md)). Scripts that log in by themselves (Python, Node) raise an alert.
  * **Data folders behind a junction or symbolic link are not watched.** Discovery lists them
    with a warning.
  * **Apps without a known signer:** for a catalog app whose builds are unsigned (some
    Chromium and Gecko forks), an unsigned program in its install folder is trusted by path.
    A stealer running as administrator could drop a copy there. Apps with a known signer
    (Chrome, Edge, Firefox, Telegram, ...) never trust an unsigned file, wherever it lives.
  * **DLL side-loading:** a signed program in a user-writable folder that loads a malicious
    DLL is killed, but not quarantined (only unsigned files are).
  * **What you accept in the learning review may read that app's data** from then on, no matter who starts it. SpyCut never offers script hosts, copy
    tools and the like, but it cannot know every program that can be misused.
  * **Files encrypted with Windows (EFS)** cannot be read by SpyCut. An encrypted copy of a browser profile or a Telegram session is therefore not recognised as
    a copy.
  * **Programs on a network share** are never opened by SpyCut, so they cannot be checked, learned or whitelisted.
  * **Relaunch window:** Windows reports a new process slightly after it starts, so a
    restarted stealer can run for a fraction of a second before it is killed. The network
    is already off by then.
  * **Restore shortcut:** a program running as you can change any shortcut on your Desktop.
    The UAC prompt is the real gate: only confirm it right after you double-clicked the
    shortcut yourself.

## A hijacked app gets no further

A valid signature is no free pass. Each app may read **its own** data and nobody else's. Discord has no business in your
browser, your wallets or your Telegram, so if it reads them, it is killed and the network is cut, however genuine its
signature is.

This matters when the attacker comes in through a program you trust: an unknown hole (zero-day) in a messenger, or malicious
code patched into Discord's own files. The account of that one app may be lost. But when the attacker goes on from there to
your browser passwords, your other messengers or your wallets, SpyCut kills the app right after the first protected file it reads.

| Who reads | Whose data | Armed | Learn |
|---|---|---|---|
| Discord, Telegram, Steam, a wallet, ... (signed) | another app's | **Killed, network cut** | **Killed, network cut** |
| A browser | a messenger's or a wallet's | **Killed, network cut** | **Killed, network cut** |
| A browser | another browser's (Edge imports from Chrome) | Report only | Report only |
| Any other signed program SpyCut does not know | any protected app's | **Killed, network cut** | Recorded only |
| Unsigned program or script | any protected app's | **Killed, network cut** | **Killed, network cut** |

Exceptions are Defender, Windows Search, OneDrive in the folders it syncs, a few tools that read one app's data by design (NVIDIA's reads
Steam's game list), and what you allowed yourself. Signed programs are killed but not quarantined.

The limits: the hijacked app's **own** data is not protected from it. And as with every alert, SpyCut acts right *after* the first
read, so look at [Did anything leak?](#did-anything-leak) in the report.

## Prior art

The detections are well known in enterprise security. This project packages them for a
**single home PC**: no SIEM, no EDR licence, no dependencies. It also **responds
automatically** (kill plus network cut) instead of only alerting.

| Project | What it does | Difference |
|---|---|---|
| Splunk Security Content: *Non Chrome Process Accessing Chrome Default Dir*, *Credentials from Password Stores Chrome Login Data Access* | Security 4663 on Chrome files, with a process-*name* exclusion list | SpyCut requires path **and** a valid signature from the expected publisher. A renamed `chrome.exe` in `%TEMP%` does not pass. |
| Elastic: *Potential Cookies Theft via Browser Debugging*, *Access of Stored Browser Credentials* | Alerts on remote-debugging flags and credential-file access | Same signals, plus automatic response |
| Palo Alto Cortex XDR: Credential Gathering Protection | Commercial EDR module | Free, local, auditable |
| scidrow-hunter (hobby project, Python) | Polls every ~5 s for unverified processes holding Chrome / Telegram files with an external connection, then kills them | Event-driven (sub-second target), more apps, cuts the network |

## Install

Requires Windows 10 22H2+ or Windows 11 and **Windows PowerShell 5.1** (`powershell.exe`,
not PowerShell 7).

See what would be monitored, without changing anything and without elevation (current user
only):

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\install.ps1 -DryRun
```

Recommended first: a **Microsoft Defender Offline scan** (Windows Security > Virus & threat
protection > Scan options). SpyCut notices a stealer when it reads your data; it does not search
the disk for one that is already there.

**With a window.** Download **`SpyCut-Setup.exe`** from the [latest release](https://github.com/eternalyouthy/spy-cut/releases/latest) and start it. You choose the mode, 3, 7 or 14 days of learning, trusted programs and other options in the
window. It also updates and uninstalls. Every version has a [release](https://github.com/eternalyouthy/spy-cut/releases) of its own, and older ones stay there. GitHub builds the file
from the source code of that version, after all tests have passed; `gh attestation verify SpyCut-Setup.exe --repo eternalyouthy/spy-cut` checks that. To build it yourself (it needs nothing
that Windows does not have):

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\tools\installer\build-installer.ps1
```

The file lands in the repository folder (git ignores it). It only unpacks the scripts of this repository into a folder that normal programs cannot
change, runs `install.ps1` there and deletes the folder again; this repository contains no exe. It is not
code-signed, so Windows SmartScreen or Smart App Control may warn about it (**More info** > **Run anyway**) or block it.
Then use the scripts. Without a window: `SpyCut-Setup.exe /quiet /mode:learn /learndays:7`, or
`/uninstall /quiet` (more switches: start it with a wrong one, such as `/help`).

**With the scripts.** Double-click **`install.cmd`** and confirm the Windows (UAC) prompt, or install from an elevated
prompt. It covers all user profiles:

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\install.ps1
```

A first install asks how to start:

| Answer | Mode | What it means |
|---|---|---|
| Enter | **Learn**, automatic length | 7 to 14 days. Recommended. See [Learning mode](#learning-mode) |
| `1` to `60` | **Learn** for that many days | Fewer than 7 days can miss a program that runs weekly |
| `A` | **Armed** at once | Full protection now, also against unknown *signed* programs; expect more false alarms at first |

Without the question: `-LearnDays 21`, `-Mode Learn`, `-Mode Armed`, or `-Mode Test` (reports and
message boxes only; nothing is killed, blocked or learned). At the end, install lists unsigned programs in
user-writable folders that start with Windows and what Defender found in the last 30 days. It only
shows them. Installing over an existing copy updates it and keeps its mode, whitelist and reports.

Check that it works. Run the simulator as your **normal** user (it copies Chrome's
`Login Data` to a temporary folder from `powershell.exe` and deletes the copy again):

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\tests\sim\sim-copy-login-data.ps1
```

Then look at the result from an elevated prompt (watcher counters, recent reports). The
reports are in `%ProgramData%\SpyCut\reports`:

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

### Learning mode

Your PC has programs that SpyCut does not know and that read browser or messenger data for good
reasons: backup, antivirus, sync clients, a password manager. Learning mode finds them before Armed
mode would stop them. It is **not** a period in which everything is trusted:

| Who reads your data | While learning |
|---|---|
| Unsigned program (or a broken signature) | **Stopped, network cut, quarantined**, as in Armed mode |
| Script or script host (PowerShell, Python, `rundll32`, ...), however well signed | **Stopped, network cut**, as in Armed mode |
| Program with a valid signature that SpyCut does not know | Recorded, not stopped |

Nothing is trusted without you. If SpyCut trusted whatever it saw in the first days, a stealer that was
already on the PC would be trusted forever. And if something unsigned is caught while learning, it may
have been there before SpyCut: the report says so and starts with what to do about your passwords.

When the time is up, a message box asks you to open the Restore window (the `SpyCut` shortcut) and
choose **Learning > Review learned programs**. You do not have to wait for that: the same button works
from the first day, and below it you can pick another length (3, 7 or 14 days).
The review shows each program, its publisher, and whose data it read:

* ticked for you: signed, in a folder only administrators can change;
* not ticked, with a warning: signed, but in a folder any program can write to, or part of Windows
  (Explorer reads files for whoever sits at the keyboard);
* never listed: unsigned programs and script hosts. For those there is only the false-positive button of
  the alert itself.

A program you trust may read **only the apps it was seen reading**. A backup tool learned with
Chrome that one day reads Telegram is an alert. SpyCut never switches to Armed by itself; until you
decide, it keeps learning, and reminds you at logon.

Tools that read browser cookies by design (cookie exporters, `yt-dlp --cookies-from-browser`) behave
exactly like a stealer. Learning mode does not try to tell them apart: they are stopped. A standalone
`.exe` can then be allowed as a false positive, in exactly that version. A script cannot: that would mean
trusting `python.exe` or PowerShell for every script, a stealer's included.

### The icon next to the clock

The SpyCut logo with a coloured light. A click opens the SpyCut window (Windows asks for administrator rights).

| Light | Meaning |
|---|---|
| Green | SpyCut runs, and its last self-test saw everything it should |
| Yellow | Needs you, or is not verified yet: learning is finished, test mode, just started |
| Red | The network is off, there is a new alert, or **SpyCut is not working** |

It sits behind the arrow with the other icons. Drag it onto the taskbar if you want to see it all the time; it stays where you put it.
It cannot be closed: if it is ended, it comes back within about 10 seconds. If the watcher stops, the icon turns red by itself within 3 minutes. The icon only shows and
opens things: protection does not depend on it, and it cannot restore the network. It uses about 23 MB of memory. Green does not mean that
nothing was stolen before.

### After an alert: the Restore window

Install puts a shortcut named **SpyCut** on every user's Desktop. The gate is the Windows
(UAC) prompt it asks for, which a program cannot click for you. If you prefer a name that
does not stand out, `install.ps1 -RandomRestoreShortcut` gives it a random innocuous one
(for example `Maple Harbor 47`, shown once at the end of install; `-NewRestoreShortcut`
picks another). That is obscurity, not security. An existing file of yours with the same
name is never replaced. At logon, a missing shortcut is put back for logged-on users.

Double-click it and confirm the UAC prompt. If the network is off, the first page says what happened and
shows the way back in three steps: **Open report**, read it, tick **"I have read the report"**,
**Restore network**. **Alerts** lists all alerts with their details, **Quarantine** the files SpyCut moved
away (original path, SHA-256, signature). An open window follows by itself: a new alert or a change of the network block shows up within a few seconds, and
a new alert has to be read and ticked again. The window is dark; **Dark | Light** at the top changes that. A click on
the SpyCut name at the top shows the version and where new ones are published: SpyCut never goes online, so it does not
update itself.

The buttons work only after the tick:

* **Restore network** reverts exactly what the lockdown changed: SpyCut's block filters and
  rules, disabled adapters, firewall profiles it turned on. It clears the relaunch watch list.
  Quarantined files stay in quarantine.
* **False positive: trust this program** puts the file back from quarantine
  (original location, permissions and Mark-of-the-Web), adds the program to the whitelist
  for the apps named in the alert (not for the others), and restores the network.
  * A **validly signed** program is whitelisted by path **and** signer. If it lives in a
    user-writable folder, you must also type the confirmation word.
  * An **unsigned** program needs the typed confirmation word, after a strong warning. It is
    trusted only in **exactly this version** (file timestamp and size). After any change, it
    is treated as unknown again.
  * A program with a **broken or unverifiable** signature cannot be whitelisted.
* **Keep offline** only records your decision.

Every decision is appended to the report (`%ProgramData%\SpyCut\reports`), to `state.json`,
the SpyCut log and the Application log. The watcher picks up a restore or a new whitelist
entry within about 10 seconds.

### Emergency: get the network back without the Restore shortcut

If a lockdown was a false positive and the Restore shortcut is missing or broken (or was
never created), double-click **`emergency-restore.cmd`** in `%ProgramData%\SpyCut\app` (or in the repository folder) and
confirm the Windows (UAC) prompt. Or, from an elevated prompt:

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File "$env:ProgramData\SpyCut\app\emergency-restore.ps1"
```

It works offline and needs only administrator rights. It switches SpyCut to **Test
mode** first (so the same false positive cannot lock you out again a second later), records
that the lockdown has ended, removes SpyCut's block filters, disables SpyCut's firewall block
rules, re-enables network adapters the lockdown disabled, and notes what it did in
`%ProgramData%\SpyCut\reports`. `-KeepProtection` keeps the current mode. Re-arm later with
`install.ps1 -Mode Armed` (or `-Mode Learn`). `uninstall.ps1` also lifts a lockdown completely.

Turning Windows Firewall off, resetting it (`netsh advfirewall reset`) or re-enabling the
network adapters does **not** bring the network back during a lockdown, whoever does it: see
[A lockdown cannot be lifted by accident or by malware](#a-lockdown-cannot-be-lifted-by-accident-or-by-malware).

When the elevated script runs, it uses the copy in the protected install folder if it can, not
the one in your (user-writable) checkout. Like any admin action, it is only as trustworthy as
the prompt you start it from.

### What install changes on your system

Nothing is hidden, and `uninstall.ps1` undoes all of it. Three exceptions: if SpyCut's `state.json`
was lost, the audit settings from before SpyCut are unknown and stay on (uninstall says so); if it was lost during a lockdown that had
to turn network adapters off, every adapter that is off is turned on, also one you had turned off yourself; and a
suspicious file that is still in use stays blocked where it is (uninstall names it):

* **Install folder.** `%ProgramData%\SpyCut`. Only SYSTEM and Administrators can change
  anything in it (the watcher runs code from it as SYSTEM). Users can read the code
  (`app\`, with `app\bin\SpyCut.Core.dll` compiled locally from `src\Core\*.cs`) and
  `spycut.ico` (drawn locally from `src\LogoGeometry.psd1`), which are public anyway.
  `data\` (config and its approved copy, state, signature cache, the list of what starts by itself, heartbeats, signs of tampering of the last day, a small
  test file, the list of learned programs), `logs\`, `reports\` (every user's
  incidents), `quarantine\` and `recordings\` are closed to users. `user-reports\<SID>\` holds each user's
  copy of the reports, readable by that user only, opened by the `SpyCut reports` shortcut
  on their Desktop. The watchdog checks this layout every 5 minutes and puts it back; it
  raises an alert if someone other than SYSTEM or Administrators could change something.
* **Audit policy.** The *File System* subcategory gets *Success* auditing (by GUID, so it
  works on any language). `SCENoApplyLegacyAuditPolicy` is set to 1, so legacy category
  policy cannot override it. The previous values are restored on uninstall.
* **Audit SACLs.** "Everyone, ReadData, Success" goes on the discovered files, or on their
  folders as inherit-only (see [docs/TARGETS.md](docs/TARGETS.md)). Only SpyCut's own
  entry is ever removed.
* **Security log size.** Only if you agree at install: raised to 256 MB, restored on
  uninstall.
* **Status icon** `app\bin\SpyCut.Tray.exe`, compiled locally from `src\Tray\Tray.cs`. The watcher starts it with the rights of each logged-on user. It reads
  `%ProgramData%\SpyCut\status.json` (a light and a sentence, readable by all users) and changes nothing. Updating from 1.1 - 1.2.1 and uninstalling remove
  the value `IsPromoted` of this icon under `HKCU\Control Panel\NotifyIconSettings`, which those versions had set.
* **Scheduled tasks** in the folder `\SpyCut`, all running as SYSTEM:
  * `Watcher`: at boot, restarted on failure;
  * `Watchdog`: every 5 minutes;
  * `Rediscover`: at logon and daily.

* **Process creation auditing.** The *Process Creation* subcategory gets *Success* auditing
  (event 4688) and `ProcessCreationIncludeCmdLine_Enabled` is set to 1, so the watcher knows
  each process's parent, start time and command line. Previous values are restored on
  uninstall.
* **Firewall block rules**, pre-created **disabled** in the group `SpyCut`. Only a detection
  in Armed or Learn mode enables them. With `-KeepRdpFromLan` they leave TCP/UDP 3389 from private
  address ranges open.
* **Windows Filtering Platform (WFP) provider and sublayer** named `SpyCut`, persistent and
  empty. Only a lockdown adds SpyCut's block filters to them (plus permits for loopback and,
  with `-KeepRdpFromLan`, inbound RDP from private ranges); restore removes the filters,
  uninstall removes the provider and sublayer too. `netsh wfp show filters` lists them.
* **Event source** `SpyCut` in the Application log.
* **Event tracing (ETW) session** `SpyCut`, only while the watcher runs, for
  ["Did anything leak?"](#did-anything-leak). `logman query -ets` lists it. A second one, `SpyCut.Recording`, exists only while you
  [record a program](#recording-what-does-this-program-really-do).
* **Quarantine folder** `%ProgramData%\SpyCut\quarantine` (SYSTEM and Administrators only),
  used only in Armed and Learn mode.

* **Restore shortcut** (`SpyCut.lnk`, or `<random words> NN.lnk` with `-RandomRestoreShortcut`)
  on the Desktop of every user profile.
  It starts `%ProgramData%\SpyCut\app\src\Restore.ps1` elevated. Uninstall removes it, but
  only links that really point at that script.

### What happens on a detection

This is Armed mode, and Learn mode for everything except unknown programs with a valid signature. In
Test mode SpyCut only writes the report and shows the message box; the report says what Armed mode
*would* have done.

1. **Freeze.** The offending process and its children are suspended, children first, so
   paired processes cannot restart each other. From here on SpyCut acts only through the
   handles it holds, never by PID, and checks each process's start time to rule out PID
   reuse.
2. **Kill** the frozen set. Its parent is killed too only if it is unsigned, lives in a
   user-writable folder, started before the child, and is not a system process such as
   `explorer.exe` or `svchost.exe` (checked by path **and** Microsoft signature, never by
   name). `-MaxAncestorKill` sets how many levels (default 1, 0 = never).
   Other programs that the same loader started at about the same time are held, too, if they are unsigned and lie in a
   user-writable folder. They are killed if they were sending data, kept the processor busy or belong together
   with the thief (same program, same folder of its own, same download address); otherwise they go on, and the report names them.
3. **Network lockdown**: SpyCut adds its own block filters to the Windows Filtering Platform
   and switches the pre-created firewall block rules on (tens of ms). Loopback keeps working.
   If neither can be used, network adapters are disabled instead.
4. **Relaunch watch.** If the killed program is started again (by its loader, a scheduled
   task, a service, a Run key), the new copy is killed and the report names who started it.
   Persistence entries are reported, not deleted.
5. **Quarantine** (`-NoQuarantine` turns it off): an unsigned image in a user-writable
   folder that is not whitelisted is moved to the quarantine folder, so nothing can start
   it again. Signed programs are never quarantined.
6. **Report** for every logged-on user in their own folder `%ProgramData%\SpyCut\user-reports\<SID>`
   (they can read it, only SpyCut writes it), opened by the `SpyCut reports` shortcut on their
   Desktop, plus the full copy in `%ProgramData%\SpyCut\reports`;
   a **message box** in every session, and an entry in the Application log. Both the report and the
   box say whether the program [sent anything](#did-anything-leak) after it read your data.

Windows logs process creation slightly *after* the process starts, so a relaunched copy can
run for a fraction of a second before it is killed. By then the network is already off.

**Remote access warning.** A lockdown cuts off Remote Desktop unless you installed with
`-KeepRdpFromLan` (LAN only). Tailscale, ZeroTier, RustDesk, AnyDesk, TeamViewer and Parsec
are always cut off. If the adapter fallback is used, no exemption works at all.

### Did anything leak?

SpyCut sees a read only after it has happened, so after an alert the real question is whether the data left
the PC. The report answers it with numbers (section 3a): how many bytes the program and everything it
started sent after the read, how much of that before the kill and before the network was off, where to,
and one conclusion:

| Sent after the read | The report says |
|---|---|
| Nothing | The theft most likely failed |
| Less than 4 KB | Possible: perhaps only the set-up of a connection, but a few passwords would fit |
| 4 KB or more | **Assume your data was stolen**: change your passwords from another device |
| Cannot be told (events lost, program still running, ...) | Unclear or unknown, and why |

* **What is recorded:** for each program, how many bytes it sent to which address, and the names it looked up
  (DNS). It stays in memory only: 60 seconds for the byte counts (up to two minutes after an alert), 10 minutes for the names.
  Only an alert writes something to disk: the numbers of the program in question, plus the programs that
  sent the most in the same time, for comparison.
* **What is never recorded:** content. SpyCut does not decrypt or store your traffic. That would need
  a certificate that can open all your HTTPS, and a buffer full of your passwords and cookies: exactly
  what a stealer is looking for. ([D47](docs/DECISIONS.md) has the details.)
* **Limits:** sizes cannot prove *what* was sent. If a stealer makes another program send the data
  (for example by injecting code into it), it is missing from the count. The same goes for WSL, virtual machines and
  files copied to a network share. If in doubt, change your passwords.

### A lockdown cannot be lifted by accident or by malware

Malware often turns Windows Firewall off as routine preparation, without knowing anything
about SpyCut. So the lockdown does not depend on the firewall:

* **Its own filters.** The block filters live in the Windows Filtering Platform, the layer
  underneath Windows Firewall. Turning the firewall off, `netsh advfirewall reset` or a
  third-party firewall taking over leave them in place. After a restart Windows puts them back as soon as its
  filtering service starts, early in the boot and without SpyCut. The firewall rules are a second layer.
* **Every undo is undone at once.** While a lockdown is active, SpyCut watches for its
  filters being deleted, its rules being disabled or deleted, firewall profiles being turned
  off, the firewall or filtering services being stopped and disabled adapters being turned
  back on, and blocks again within milliseconds (the watchdog does it every 5 minutes if the
  watcher itself was stopped). There is no exception for "a person did it": from inside the
  PC, you at the keyboard and malware running as administrator look the same.
* **You are told every time.** A message box says: *"Something just tried to turn the
  network back on: either you or a malicious program. SpyCut blocked it again."* and how to
  restore properly. At most one box per 30 seconds; attempts in between are counted, so a
  malware loop cannot flood your screen. Every attempt is listed in the report (what was
  changed, which processes had just started), and repeated attempts are flagged: *"something
  keeps trying to reconnect: likely still active malware"*.
* **The only ways out** are the Restore shortcut (UAC), `emergency-restore`, and
  `uninstall.ps1`. Each one records that the lockdown ended *before* it lifts anything, so
  SpyCut stands down instead of fighting it.

Honest limit: this stops generic "turn the network back on" steps and makes every attempt
visible. An attacker with administrator rights who targets SpyCut specifically can still stop
the watcher, add a higher-priority WFP permit of their own, or run SpyCut's own restore
script. Nothing that runs on the same PC can be final against that (see the threat model).

### If SpyCut itself was stopped

A healthy PC has no reason to stop SpyCut. If something kills it, freezes it or blinds it, the most
likely explanation is malware that knows about SpyCut. So being stopped is itself an alert: a message
box and a report on your Desktop.

**What to do if you see "Something other than SpyCut stopped SpyCut":**

1. Did you end it yourself (Task Manager, Task Scheduler, a "cleaner" tool)? Then nothing is wrong.
2. Otherwise run a Microsoft Defender Offline scan.
3. Change your passwords from **another** device and end the other sessions of your messengers and accounts.
4. If the scan finds something, or the alert comes back: consider reinstalling Windows.

The report names the last sign of life and the commands and programs that ran around that time.

**What raises the alert**

* The watcher was ended or frozen. SpyCut writes down a reason before every stop of its own (update,
  uninstall, daily restart) and recognises a shutdown or restart of Windows, sleep and its own crashes. Only a
  stop without any of these is an alert. The watchdog looks every 5 minutes and starts the watcher again;
  Windows itself often does so after a minute.
* A sensor went blind. Every 10–20 minutes (and after every start and after sleep) SpyCut starts a small test
  process that reads a file of SpyCut's own, sends 16 bytes from this PC to itself and asks for a name without
  using the network. Nothing leaves the PC. If the watcher does not see all of it twice in a row, it repairs what
  it can, tests again and tells you the result. This also catches an event log that still "runs" but records nothing.
* Something else stopped SpyCut's network accounting, or turned the watchdog off.
* The Windows auditing that SpyCut depends on was turned off, its audit entry was removed from a watched file, or the
  Security log was cleared. SpyCut notices this when it happens and repairs what can be repaired at once. (A removed audit
  entry alone is reported, but does not count as a sign of tampering: installers can cause it.)
* Events reach SpyCut late, because something overloads the PC. That can be harmless (a big update, a game), so the
  first time there is only a report, and it never cuts the network by itself.
* `config.json` (the mode and the trusted programs) was changed by anything but SpyCut. The change is undone.
  This includes edits by hand: use the Restore window, or run `install.ps1` again with other parameters.

**When the network is cut.** Not for the first stop. In Armed mode it is cut if SpyCut is stopped or blinded
again within 30 minutes, if that comes together with another sign of tampering, or if the watcher cannot be
started again. You get it back as after any alert. `install.ps1 -LockdownOnStop always` cuts it at the first
time, `never` only alerts. A crash of SpyCut itself is only logged; more than one in 30 minutes is reported.

**The status line.** `status.ps1` and the Restore window say when the sensors were last seen working:

> Sensors verified at 14:32: file reads, process starts, network accounting

Yellow means not verified for more than an hour, red that a sensor or the watcher does not work. SpyCut never
says that your PC is clean: it can only say that it is able to see, and what it saw.

**The limit.** No program on Windows can be made unbeatable by malware with administrator rights. A program
written specifically against SpyCut can still freeze it and fake its signs of life, or forge the announcement of a
change. This makes the generic ways loud, not every way impossible. The signature cache and the catalog
(`targets.json`) are protected by the folder's permissions only.

### Autostart: what starts by itself?

Malware that wants to stay has to start again after a restart. The page **Autostart** lists what starts by itself on this PC: sign-in entries, Startup folders, services, drivers, scheduled tasks,
Store apps and WMI subscriptions. Every entry is in one of seven lists, the newest on top. Each list can be folded; the signed ones and **SpyCut** are folded at first, and a search opens all:

| List | What is in it |
|---|---|
| **New** | everything that appeared in the last 24 hours, signed or not. The button next to it changes that to 3, 7, 30 or any number of days. |
| **To check** | not signed, runs a command, or SpyCut could not find out what it starts. The number on the tab counts these, also those under **New**. |
| **Not signed, but you know it** | what you marked with **Actions** > **I know this**. |
| **Signed** | every file that runs has a valid signature. |
| **Drivers, not signed** | drivers without a valid signature or without a file, and signed ones in a folder where every program can write: malware brings genuine drivers with a hole along. |
| **Drivers, signed** | the drivers of your devices and programs, with their maker. Those of Windows itself (about 400) are only counted. |
| **SpyCut** | SpyCut's own tasks. They are recognised by exactly how SpyCut registers them, not by their name. |

A click on a column heading (name, appeared, right now, signed by, starts as) sorts all lists, a second click turns the order round. A click on an entry shows the file, the command and where the entry is.

* **"I know this" only sorts the list.** It is no permission: if such a program reads your passwords, SpyCut stops it all the same. It holds for exactly this command and these files. After an update, or if somebody swaps the file,
  the entry is back under **To check** and says that it has changed.

* **"Signed" is only said if everything that runs is signed.** A task that starts the signed `powershell.exe` with an unsigned script is not signed; one that hands it a command shows *Runs a command*.
  A signature shows who made a program, not that it is harmless.
* **The date.** SpyCut looks at every sign-in, once a day and when you open the page or press **Refresh**, and notes what is new. For entries that were there before SpyCut first looked, the date is an estimate from the
  registry and the file, because Windows does not note when an entry was made.
* Parts of Windows are hidden behind **Show ... parts of Windows**; the search finds them all the same. The drivers of Windows and entries that you turned off in the Task Manager are not listed.
* SpyCut does not end, turn off or delete drivers: without one, a device or Windows itself may not start. Uninstall the program it belongs to. A driver that is loaded for a moment and removed again is not seen.
* **Right now** says whether it is running at this moment and follows once a second. Some things Windows runs inside its own processes; there it says *Not known*.
* **Actions** (or a right click on the line):
  * **I know this**, and back.
  * **Open file location.**
  * **Freeze** stops every process of it without ending it, **Unfreeze** lets it go on. Good for a look at something suspicious: it can do nothing meanwhile.
  * **End now** ends it. Unsaved work in it is lost. A service is asked to stop.
  * **Turn off autostart** uses the same switch as the Task Manager, the Task Scheduler or "Services". You turn it on again there.
  * **Delete...** asks first, then ends it, turns it off and moves the file to quarantine. **Put back** on the Quarantine page undoes that. Only this one file is moved: uninstall normal programs in the Windows settings.
* Parts of Windows and SpyCut itself cannot be frozen, ended, turned off or deleted here. Tools that other programs need (PowerShell, Python) and files in the Windows folder are not deleted.
* It does not list every way to start by itself: browser extensions, Office add-ins, `Winlogon` entries and other rarer places are missing.

### Recording: what does this program really do?

Open SpyCut, click the **red dot** at the top right, choose an installer, program, script or `.msi`, and press **Start and record**. SpyCut starts it exactly as a double-click
would and writes down what it and everything it starts do: files, registry, programs and their command lines, loaded DLLs, connections (addresses, names,
bytes). It also compares the PC before and after: what starts with Windows, Microsoft Defender's exceptions, root certificates, firewall exceptions, the
hosts file. At the end you get a verdict and the reasons for it, from fixed rules ([`src/recording-rules.json`](src/recording-rules.json)).

* **Everything about the internet is in one section:** each server with name and address, how much was sent and received, when, and by which program; names that were only looked
  up; your own network. If nothing was seen, it says so. What was sent is not recorded: it is nearly always encrypted, and reading it would mean breaking the encryption of the whole PC.
* **It ends** when you press Stop, 5 minutes after the program and all it started are gone, or after 15, 30 or 60 minutes. If the installer restarts the PC, SpyCut saves first.
  A power cut loses the recording.
* **If something is missing** (Windows dropped events, a log was overwritten), the result says what, and is not green.
* **Only this program**, not the whole PC, and never contents of files or traffic. If it opens your browser or a folder window, that is noted, but what you do in there is not recorded. Repeated actions are counted in one line, so it stays small: a program that wrote 20,000
  files gave 5 MB and cost 0.4 s of processor time (Windows Sandbox).
* **It stays on your PC**, in `%ProgramData%\SpyCut\recordings` (administrators only), until you delete it. **Save a copy to share** puts a ZIP into your `SpyCut reports` folder, in
  which user and computer names, account numbers, private addresses, e-mail addresses and the names of your own files are replaced. Look through it before you publish it.
  The format, for your own tools or an AI: [docs/RECORDING.md](docs/RECORDING.md).

Read these limits before you rely on it:

* **It is not a sandbox.** The program really runs. If it is a stealer, it steals while you record. SpyCut's protection stays on meanwhile, but try a file you don't trust in
  Windows Sandbox or a virtual machine.
* **Malware often waits**, for an hour, for the next restart, or until you are away. Nothing after the recording is in it. It can still show the autostart entry created to run later.
* **"Nothing suspicious seen" does not mean "clean".** Malware that suspects it is being watched can stay quiet.
* **A program running as administrator can notice the recording** in the list of Windows' tracing sessions. SpyCut does not touch the program itself, so nothing is to be seen from inside it.
* **The raw data is a map of your PC:** user name, folders, file names, programs. Share only the copy.
* **Large installers may run slightly slower.** A program that floods the PC with different actions (a million of them), or a disk with less than 5 GB free, ends the recording; the summary
  calls such a flood suspicious.
* **Blind spots:** drivers, code injected into other programs, Store apps (`.msix`), and work done by Windows services other than the Windows Installer. New autostart entries and
  changed settings are listed all the same, whoever made them during the recording.
* **An AI reading the data gives a second opinion.** It can miss things or make them up.

### How detection works

1. Windows writes Security event 4663 when a process reads an audited file. By default
   Windows hands Security events to subscribers in batches, up to about a second late. The
   watcher asks Windows to hand them over every 100 ms (an ETW flush; no setting is changed,
   `install.ps1 -SecurityLogFlushMs 0` turns it off). That cuts the time from
   the read to the kill from about 0.9 s to a median under 0.1 s on an idle CI runner (p95
   up to about 0.25 s, see [Measurements](#measurements)); a busy desktop will be slower.
2. The watcher subscribes to those events through a small C# shim. It filters every event
   inside the callback in microseconds:
   * the owning app (path **and** a valid signature from the expected publisher, checked
     against a cache) is dropped;
   * so are Defender, Windows Search and backup/AV tools you confirmed at install, and OneDrive
     in the folders it syncs;
   * a file with an unknown name in a watched folder is looked at: a password database under
     another name is still a password database;
   * everything else is an alert (in Learn mode the program is suspended while its signature is
     checked, and only recorded if that is valid).
3. **App updated?** A whitelisted path whose binary changed (new timestamp, size or change number) has no
   valid cache entry yet. SpyCut **suspends** that process, verifies its signature
   offline within 10 s, then resumes it, so updates don't raise false alerts. If the
   signature is wrong or the check times out, it reports. A file-system watcher also
   pre-verifies new versions as soon as an updater writes them.
4. A validly signed known **browser** reading another browser's data (for example Edge importing from
   Chrome) is reported with low severity, never as a full alert. Any other known app that reads data
   not its own [is stopped](#a-hijacked-app-gets-no-further). Repeated reads by the same
   program of the same app's data (a browser started again and again with fresh profiles by
   automation) are grouped: one report and one message box per pair and 24 hours; later reads
   only add to that report in `%ProgramData%\SpyCut\reports`.
5. The watchdog re-applies:
   * SACLs that apps drop when they rewrite a file;
   * the audit policy and the tasks.

   It writes a tamper report and shows a message box (at most one per kind and hour) when
   something was removed. It starts a stopped or frozen watcher again and reports it (see
   [If SpyCut itself was stopped](#if-spycut-itself-was-stopped)), and restarts the watcher
   every 24 h as a precaution.

### What it looks for

The catalog is data-driven ([`src/targets.json`](src/targets.json), schema in
[docs/TARGETS.md](docs/TARGETS.md)):

* **Chromium browsers:** Chrome, Edge, Brave, Opera, Opera GX, Vivaldi, Yandex, Chromium.
  Monitored: `Local State`, `Login Data`, cookies, `Web Data`, wallet extensions
  (MetaMask, Phantom, …).
* **Gecko browsers:** Firefox, LibreWolf, Waterfox.
* **Messengers:** Telegram (installer, portable, Store), WhatsApp, Discord, Signal.
* **Wallets:** Exodus, Electrum, Atomic, Armory, Bitcoin Core.
* **SSH keys:** every private key in your `.ssh` folder, whatever its name. Windows' own OpenSSH, Git for Windows, GitHub Desktop, PuTTY, WinSCP,
  FileZilla and JetBrains IDEs may read them; public keys and settings are left alone.
* **Other:** Steam, FileZilla, OpenVPN and WireGuard configs.

Not every entry has been checked against a real installation yet. Those are marked
`"verified": false` in the catalog; their paths or publisher names may be incomplete.

**Telegram started on a copy of your session.** A copied `tdata` folder logs whoever runs
Telegram on it in as you. Thieves start a Telegram.exe on the copy with `-workdir <copy>`, or
drop one next to the copied `tdata` (portable mode). For every new process SpyCut checks the
folder Telegram would use: if it is not one of your real Telegram folders and its
`tdata\key_datas` is byte-identical to yours, that is a copy of your session. It gets the same
response as a stolen password (Armed mode: the process is stopped, the network blocked), and
the report names the folder to delete. A separate Telegram of your own (another portable install,
another account) has a different key and is left alone. Starting a Telegram.exe from an
unexpected folder on your *real* `tdata` is already caught as a read of your session.

**Your browser, used by something else.** Newer stealers do not decrypt cookies themselves. They start the real browser on a copy of
your profile, with a debugging port, and ask it. SpyCut looks at every start of a known browser:

* a browser started for debugging, invisibly or with an extra extension on a **copy of your profile** (it holds the same key as yours): full response. If a
  script or an unsigned program started it, that is stopped as well;
* the same on your **real profile**: full response if an unsigned program did it or if the browser really opens itself to debugging that way (Chrome refuses), otherwise a report;
* a browser with a **profile of its own**, as test tools use it: nothing;
* a script or an unsigned program that connects to your browser's debugging port, or a program that asked for the cookie key and was refused (Chrome's event 257): full response;
* your browser suddenly listening on a port, or, with Sysmon, a suspicious program reading the browser's memory: a report.

If you debug your own browser profile at work, `install.ps1 -DeveloperMode` reports that instead of stopping it. Copies of your profile
are still stopped. If the thief was a **script** (PowerShell, Python, ...), the script file goes to quarantine, too.

Discovery runs for every local profile. It resolves each user's real folders from that
user's registry, so OneDrive and folders moved to another drive work (one on a network share is not followed), and it never uses a hardcoded drive
or name. It verifies every legitimate executable offline (embedded or catalog signature)
and caches the result.

## Measurements

Filled in from the tests in [docs/TESTING.md](docs/TESTING.md). Numbers only; a dash means
not measured yet.

| What | Result | How |
|---|---|---|
| Read → process killed (median / p95) | 36–91 ms / 111–238 ms ¹ | `tests/e2e/Invoke-E2E.ps1` |
| Read → block rules on (median / p95) | 84–121 ms / 154–296 ms ¹ | `tests/e2e/Invoke-E2E.ps1` |
| Event written → event reaches the watcher (median) | 26–69 ms with the flush; 891–893 ms without ¹ | `tests/e2e/Invoke-E2E.ps1` (stage breakdown) |
| Freeze → kill, tree of 5 processes | ~12 ms | Pester (`Response.Tests.ps1`) |
| Lockdown undone (filter deleted, rules off, firewall off / reset) → blocked again | – ² | `tests/e2e/Invoke-E2E.ps1` |
| Bytes uploaded after the read (median / max) | – | `tests/sim/sim-exfil-race.ps1` |
| Child holding the socket stopped with the tree | – | `sim-exfil-race.ps1 -Mode Child` |
| Established connection of another process cut by the block | – | `sim-exfil-race.ps1 -Mode Stream` |
| 4663 events per minute, normal use | – | `tools/FieldTest.ps1` ([TESTING.md §8](docs/TESTING.md)) |
| Watcher RAM over 48 h (start → end, growth per hour) and CPU | – | `tools/FieldTest.ps1` |
| Self-check probes detected in 48 h of normal use (read → detected) | – | `tools/FieldTest.ps1` |
| False alarms in 4 days of normal use | 0 ³ | reports and Application log |
| Microsoft Defender (real-time, cloud, tamper protection) | – | [TESTING.md §9](docs/TESTING.md) |
| Smart App Control | – | [TESTING.md §9](docs/TESTING.md) |

¹ Range over six CI runs of 10 trials each on idle GitHub-hosted Windows Server runners
(build 26100), measured from the moment the test program finished reading 4 KB of
`Login Data` (the audit event fires when the file is opened, a fraction of a millisecond
earlier). Numbers on a busy desktop will be higher: the field test measures them there. Every CI run
prints its own numbers as notices on the run page. Without the Security-log flush
([D31](docs/DECISIONS.md)) the same test gave 900–941 ms / 971–1101 ms to the kill. Almost
all of the time left is Windows delivering the event; freezing and killing take a few
milliseconds, switching the block rules on a few dozen. These runs predate the WFP filters
(milestone 3b), which are added just before the rules are switched on.

² Printed as a notice by every CI run; not yet collected here.

³ Version 1.2.2 on one Windows 11 PC, December 2026: no alert of any kind.

## Roadmap

| Milestone | Content | State |
|---|---|---|
| 0 | Repo skeleton, privacy leak guard, CI | done |
| 1 | Discovery, signature cache, `config.json`, install summary | done |
| 2 | SACL arming, persistent event watcher (C# shim), suspend-verify-resume, watchdog, `-Mode Test` | **done** |
| 3 | Freeze + kill through held handles, safe ancestor kill, relaunch watch, quarantine, firewall lockdown via pre-created rules, RDP safety, report per user, alert message box | **done** (CI end-to-end; real network cuts, message box and reports on a real PC; Remote Desktop and the adapter fallback not yet tested) |
| 3b | Lockdown that firewall off / reset does not lift: own WFP filters, every undo blocked again at once and reported | **implemented** (unit tests; CI end-to-end with a TEST-NET-only scope; a restart during a lockdown not yet tested) |
| 4 | Restore shortcut + UI, false-positive whitelisting, restore from quarantine | **done** (restore logic in CI; the window used on a real PC after real lockdowns) |
| 5a | [Learning mode](#learning-mode): signed unknown readers are recorded, everything else is still stopped; review; trust limited to one app; length of your choice | **implemented** (unit tests; CI end-to-end; the windows and the reminder not yet tested on a VM) |
| 5e | Graphical installer (dark and light): install, update, uninstall | **implemented** (unit tests; CI installs and uninstalls with the finished file); [releases](https://github.com/eternalyouthy/spy-cut/releases) built by GitHub Actions |
| 5b | ["Did anything leak?"](#did-anything-leak): bytes sent after the read, where to, and a conclusion in the report | **implemented** (unit tests; the count checked against a local listener in Windows Sandbox; in the CI end-to-end test) |
| 5 | [Alerts when SpyCut itself is stopped](#if-spycut-itself-was-stopped) (**done**), resistance to an overloaded PC and to helpers of the thief (**done**), full test suite, measurements table, demo GIF, `v1.0` | functions **done**; in daily use on real PCs; some measurements and the demo GIF open |
| v1.1 | Browser started on a copied profile or for debugging, browser listening on TCP, Chrome event 257, quarantine of script payloads, Sysmon, status icon | **implemented** (unit tests; a real Chrome with a made-up profile; not yet tested on a VM) |
| v1.2 | [Recording](#recording-what-does-this-program-really-do): what one installer and everything it started did | **implemented** (unit tests; a made-up installer recorded in Windows Sandbox and in the CI end-to-end test; not yet tried with real installers) |

Design decisions and their reasons are in [docs/DECISIONS.md](docs/DECISIONS.md).

## Development

* Testing in detail (unit, end-to-end, manual tests on a clean VM): [docs/TESTING.md](docs/TESTING.md).
* Tests: `Invoke-Pester -Path tests` (Pester 3.4, which ships with Windows, is enough).
  Tests that change the system (SACLs, audit policy, the Security-log end-to-end test) run
  only elevated **and** with `SPYCUT_E2E=1`. CI sets this on its throw-away runner.
* Foreground watcher for debugging (elevated, with the `Watcher` task stopped):
  `Watcher.ps1 -Console` in `%ProgramData%\SpyCut\app\src`.
* Logo: the sources are in `assets/logo` (SVG) and `src/LogoGeometry.psd1`; how they are built
  and the font licence: [docs/LOGO.md](docs/LOGO.md). `tools/render-logo-preview.ps1` renders
  the icon at every size to `%TEMP%` for a visual check.
* Privacy: this repository must never contain data from a developer's machine. Read
  [CONTRIBUTING.md](CONTRIBUTING.md) before your first commit.

## License

See [LICENSE](LICENSE).
