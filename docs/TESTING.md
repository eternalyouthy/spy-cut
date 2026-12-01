# Testing SpyCut

Three layers:

1. **Pester unit tests** (`tests/*.Tests.ps1`): synthetic data, no elevation, run anywhere.
2. **Elevated end-to-end test** (`tests/e2e/Invoke-E2E.ps1`): a full Armed-mode cycle with
   latency measurement. CI runs it on every push on a fresh runner.
3. **Manual tests** (this page): what needs a real desktop, real apps and a human. Do them in a
   **clean VM** (never on a machine with data you care about). Screenshots and numbers from
   them go into the README without user names, host names or paths.

Run everything with **Microsoft Defender fully on** (real-time, cloud-delivered protection,
tamper protection). Write down any Defender detection; the design should change rather than
users being told to add exclusions.

## 1. Unit tests

```powershell
powershell -NoProfile -Command "Invoke-Pester -Path tests"
```

Tests that change the system (SACLs, audit policy, the Security log) run only elevated
**and** with `SPYCUT_E2E=1`.

## 2. End-to-end (throw-away machine only)

```powershell
$env:SPYCUT_E2E = '1'
powershell -NoProfile -ExecutionPolicy Bypass -File .\tests\e2e\Invoke-E2E.ps1 -Trials 20
```

It refuses to run if SpyCut is installed. What it does:

* installs in Armed mode;
* swaps the lockdown rules for same-named rules that block only TEST-NET-1, so the machine
  stays online;
* lets a freshly built unsigned test program read Chrome's `Login Data` (a dummy profile is
  created if there is none) and checks kill, lockdown, report and quarantine;
* restores the network through the Restore window's code, then tests the false-positive
  path (restore from quarantine, pinned whitelist, the program then runs untouched);
* a loader + worker pair that restart each other: both are stopped together;
* a temporary per-user scheduled task: the report names it, Task Scheduler is left alone, a
  renamed copy started by a second task is caught as a relaunch (size + SHA-256), and the
  next run cannot start the quarantined file;
* a file held open by another process: Deny Execute in place plus a move at the next
  restart, both undone by the false-positive restore;
* uninstalls and checks that nothing is left.

It prints median and p95 for **read → kill** and **read → block**, the median of each stage
(event log delivery, queue, freeze, kill, block), and writes JSON to
`%TEMP%\spycut-e2e-results.json`.

The swapped rules prove that the rules get switched on in time, not that real traffic stops.
That is what test 4 measures.

## 3. Restore window (manual, clean VM)

1. `install.ps1 -Mode Armed`. Note the shortcut name printed at the end and check that the
   shortcut is on every user's Desktop.
2. Run `tests\sim\sim-copy-login-data.ps1` as the normal user, in a window you can lose.
   Expected: the window dies, the network goes off, a message box names the report and the
   shortcut.
3. Double-click the shortcut. Expected: a UAC prompt, then the window with the alert.
   * The buttons stay disabled until "I have read the report" is ticked.
   * **Restore network** brings the network back. `status.ps1` then shows no active lockdown.
   * The report (install folder) ends with a "DECISION (Restore window)" block.
4. Repeat with an unsigned program: build one with
   `tests\sim\New-SuspectExe.ps1 -Directory $env:TEMP\x`, then run
   `suspect.exe read "<path to Login Data>" 30`. Expected: killed and quarantined.
   * **False positive**: the warning appears, and typing anything but `TRUST` changes nothing.
   * With `TRUST`: the file is back in place, with its Mark-of-the-Web if it had one.
   * Running it again does nothing (whitelisted). After the file changes, it is caught again.
5. Locked quarantine: keep the test program open from a second process
   (`[IO.File]::Open(...)` with `FileShare.Read`) while it gets killed. Expected:
   * Deny Execute in place, plus a move scheduled for the next restart;
   * the Restore window shows "blocked in place";
   * False positive undoes both, and after a reboot the file is still there.
6. `install.ps1 -NewRestoreShortcut`: the old shortcuts disappear, new ones appear.
   `uninstall.ps1`: all shortcuts are gone.

## 4. Exfiltration race

Needs a second machine or VM on the same LAN. **Never use an internet host.**

```powershell
# on the second machine
powershell -ExecutionPolicy Bypass -File .\tests\sim\sim-exfil-race.ps1 -Listen
# on the SpyCut machine (Armed), normal user
powershell -ExecutionPolicy Bypass -File .\tests\sim\sim-exfil-race.ps1 -Sink <LAN address> -Mode Read
```

The sink prints the bytes received after the READ marker. Run it 10 times and record the
median and the maximum. Then:

* `-Mode Child`: a child process holds the socket. Is its upload stopped with the tree?
* `-Mode Stream` in one window (the bystander), then `-Mode Read` in another. Does enabling
  the block rule cut the bystander's **already established** connection? Record yes or no.

## 5. Atomic replacement (per `replaced` target)

For every catalog item with `"save": "replaced"`:

1. Open the app, change a setting, close it. The file is then rewritten by rename.
2. Run a reader on the new file, for example
   `suspect.exe read "<file>" 5` as the normal user, in Test mode.
3. Expected: a report. The folder-level SACL covered the new file. `status.ps1` shows SACL
   losses; a rising counter means an item should be armed at folder level.

## 6. Auto-update

With the watcher running (Armed):

* Update Discord or Telegram (or let the browser update). Expected: in the log,
  `verified + resumed`; no alert, no lockdown.
* Replace the app's exe with an unsigned copy at the same path (for example the test
  program renamed). Expected: suspend, verification fails, kill, lockdown.

## 7. Edge import from Chrome

Turn on Edge's "import browser data from Google Chrome on each launch", then start Edge.
Expected: a **low**-severity report ("one app read another app's saved data"); no kill and
no lockdown. Record where Edge keeps this setting on the build you tested (still unverified,
see `docs/TARGETS.md`).

## 8. False-positive soak

In Armed mode, use the browsers, Telegram, WhatsApp and Discord normally for 30+ minutes.
Update a browser and reboot. **Zero alerts expected.** Then measure the event rate (test 9).

## 9. Watcher soak (48 h)

```powershell
powershell -ExecutionPolicy Bypass -File .\tools\Measure-Soak.ps1 -Hours 48
powershell -ExecutionPolicy Bypass -File .\tools\Measure-Soak.ps1 -Summarize
```

The summary gives:

* watcher RAM: first, last, max, and growth per hour of the last watcher process;
* handle counts;
* 4663 and 4688 events per minute;
* restarts (the planned 24 h restart counts too).

Expected: no steady memory growth.

## 10. Defender and Smart App Control

* Defender: record any detection or block during install, the E2E test, the simulators and
  the Restore window. Check Protection history.
* Smart App Control (Windows 11, clean install with SAC **on**). It may block the locally
  compiled `SpyCut.Core.dll`. If it does, install falls back to compiling in memory at start
  (`core.loadMode = inmemory` in `config.json`, `status.ps1` shows it). Record which case
  happened, and whether the in-memory fallback is allowed.

## 11. Demo GIF

Record it in a clean VM, 15 seconds:

1. the simulator runs;
2. its window dies;
3. the alert box appears;
4. the report is on the Desktop;
5. the shortcut opens the Restore window;
6. the network is back.

Show no user name or host name (use a neutral VM account name and host name).

## Recording results

Fill the measurements table in the README:

* E2E: median and p95 latency, and the number of trials;
* exfiltration race: bytes after the read (median and maximum), and the answers for the child
  and the bystander;
* 4663 events per minute during normal browsing;
* watcher RAM over 48 h;
* Defender and Smart App Control results.

Numbers only: no paths, names or addresses.
