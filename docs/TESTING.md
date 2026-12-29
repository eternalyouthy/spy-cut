# Testing SpyCut

Three layers:

1. **Pester unit tests** (`tests/*.Tests.ps1`): synthetic data, no elevation, run anywhere.
2. **Elevated end-to-end test** (`tests/e2e/Invoke-E2E.ps1`): a full Armed-mode cycle with
   latency measurement. CI runs it on every push on a fresh runner.
3. **Manual tests** (this page): what needs a real desktop, real apps and a human. Do them in a
   **clean VM** (never on a machine with data you care about). Screenshots and numbers from
   them go into docs/DETAILS.md without user names, host names or paths.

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
* swaps the lockdown rules for same-named rules that block only TEST-NET-1 and sets
  `response.lockdownTestNetOnly`, so the WFP block filters cover only TEST-NET as well and the
  machine stays online (it runs no trial until the watcher confirms that scope);
* lets a freshly built unsigned test program read Chrome's `Login Data` (a dummy profile is
  created if there is none) and checks kill, lockdown, report and quarantine;
* restores the network through the Restore window's code, then tests the false-positive
  path (restore from quarantine, pinned whitelist, the program then runs untouched);
* a loader + worker pair that restart each other: both are stopped together;
* a loader that lets `powershell.exe` and `cmd.exe` do the reading, and one in Program Files that lets a quick `cmd.exe` do it:
  the loader is stopped and quarantined (D87). The test cuts its own link to the CI runner first (`Start-Detached.ps1`), or the runner would count as the loader;
* a temporary per-user scheduled task: the report names it, Task Scheduler is left alone, a
  renamed copy started by a second task is caught as a relaunch (size + SHA-256), and the
  next run cannot start the quarantined file;
* a file held open by another process: Deny Execute in place, undone by the false-positive restore;
* Telegram started on a copy of a dummy session (random key bytes, copy made before install):
  stopped, reported as a session copy;
* a recording of a harmless made-up installer: Run key, task, unsigned program, encoded command, bytes sent, copy without names; one that reads passwords is stopped and gets a red verdict;
* SSH keys: `ssh-keygen` (Windows' own, and Git's if installed) makes and reads a test key without an alert; an unsigned program that reads it is stopped;
* the status icon: compiled, its status written, running in the session of the logged-on user (if there is one) and started again after it was ended;
* Chrome (if installed) started by a script on a copy of the profile with a debugging port: launcher and browser stopped, high severity;
* did anything leak: the normal trials send nothing, and their reports must say so. Then a test program sends zero bytes
  to a listener on the machine's own private address, before and after its read, and another one lets its child do the
  sending. The numbers in the report must match what the listener received;
* undoing a lockdown: deletes one WFP filter, disables the rules with `netsh`, runs
  `netsh advfirewall set allprofiles state off` and `netsh advfirewall reset`, tries to stop
  the firewall service, then 30 rule disables in 3 s. Each must be blocked again (time printed),
  the WFP filters must stay throughout, the report must count the attempts with at most one
  message box per 30 s, and the restore afterwards must lift everything without the guard
  putting it back;
* learning mode: a reinstall with `-LearnDays 9`; an unsigned program and a copy with `powershell.exe` still
  get the full response; a signed program (signed with a temporary certificate that the machine trusts only
  during the run) is recorded and not stopped; after the review it may read that app's data in Armed mode and is
  stopped when it reads another app's;
* uninstalls and checks that nothing is left (also no WFP provider, sublayer or filter, and no trace session).

It prints median and p95 for **read → kill** and **read → block**, the median of each stage
(event log delivery, queue, freeze, kill, block), and writes JSON to
`%TEMP%\spycut-e2e-results.json`.

**Self-defence** has its own run (6 to 8 minutes, same rules: throw-away machine, `SPYCUT_E2E=1`):

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\tests\e2e\Invoke-SelfDefenseE2E.ps1
```

It checks that a planned restart, a crash of the watcher itself and an uninstall raise no alert; that killing the watcher,
freezing it, stopping its trace session, editing `config.json` and turning the watchdog off each raise one; and that the
network is cut only at the second sign within 30 minutes.

The swapped rules prove that the rules get switched on in time, not that real traffic stops.
That is what test 4 measures.

## 3. Restore window (manual, clean VM)

1. `install.ps1 -Mode Armed`. Note the shortcut name printed at the end and check that the
   shortcut is on every user's Desktop.
2. Run `tests\sim\sim-copy-login-data.ps1` as the normal user, in a window you can lose.
   Expected: the window dies, the network goes off, a message box names the report and the
   shortcut.
3. Double-click the shortcut. Expected: a UAC prompt, then the window with the alert.
   * The first page says that the network is off and why. The focus is on **Open report**, never on **Restore network**.
   * The buttons stay disabled until "I have read the report" is ticked.
   * By keyboard: Tab reaches every button with a visible frame, Space ticks the box, Esc answers a question with "no".
   * Dark | Light changes the colours at once; the choice is still there after reopening the window.
   * **Restore network** asks once more. While it works the window cannot be closed.
   * **Restore network** brings the network back. `status.ps1` then shows no active lockdown.
   * The report (install folder) ends with a "DECISION (Restore window)" block.
   * Leave the window open, without clicking it, and raise another alert: it shows the new alert within a few seconds, and the tick is gone.
4. Repeat with an unsigned program: build one with
   `tests\sim\New-SuspectExe.ps1 -Directory $env:TEMP\x`, then run
   `suspect.exe read "<path to Login Data>" 30`. Expected: killed and quarantined.
   * **False positive**: the warning appears, and typing anything but `TRUST` changes nothing.
   * With `TRUST`: the file is back in place, with its Mark-of-the-Web if it had one.
   * Running it again does nothing (whitelisted). After the file changes, it is caught again.
5. Locked quarantine: keep the test program open from a second process
   (`[IO.File]::Open(...)` with `FileShare.Read`) while it gets killed. Expected:
   * Deny Execute in place; once the file is free, the watchdog moves it (within 5 minutes);
   * the Restore window shows "Blocked in place" under **Quarantine**;
   * False positive removes the block, and the watchdog leaves the file where it is.
6. `install.ps1 -NewRestoreShortcut`: the `SpyCut` shortcuts disappear, randomly named ones
   appear; `install.ps1` without it brings `SpyCut` back.
   `uninstall.ps1`: all shortcuts are gone.
7. Click the SpyCut name in the title bar. Expected: a panel with the version. **SpyCut on GitHub** opens the page in your normal
   browser, which must **not** run elevated (Task Manager, Details, column "Elevated"). Esc closes the panel.
8. As administrator, damage `%ProgramData%\SpyCut\app\src\RestoreWindow.xaml` and open the window. Expected: a plain
   message box that names `emergency-restore.cmd`. Reinstall afterwards.

## 3a. Learning mode (manual, clean VM)

1. First install with `install.cmd`. Expected: a short window says that Windows asks for administrator rights and closes after the prompt; the installation is in a second one. It asks how to start. Try a wrong answer (`99`): it asks again.
   Answer `3`. The end of the install says *Learn, 3 days*, lists unsigned autostart programs (if any) and
   recommends the Defender Offline scan.
2. Restore window, **Learning**: *Learning: day 1*, 3 days is selected. Choose another length, close and reopen the window: it is
   kept. `status.ps1` shows the same. After `install.ps1 -LearnDays 21` it says "Now: 21 days" and none of the three is selected.
3. Read a browser's `Login Data` with a signed third-party program that is not in the catalog (an editor with a
   valid signature, for example). Expected: no box, no lockdown; within seconds it is in the list of
   **Learning > Review learned programs**.
4. Run `tests\sim\sim-copy-login-data.ps1`. Expected: the full response, as in Armed mode; the box and the report
   say that the program may have been on this PC before.
5. Review: the buttons need "I have read the list". A program in a user-writable folder is unchecked and asks once
   more. **Trust ticked, switch to full protection**: the program from step 3 reads the same file without an
   alert, and is stopped when it reads another app's file.
6. Proposal: set the length to 1 day, wait a day (or set the VM's clock forward). Expected with a program on the list: a message box that
   names a time two days later; reminders once a day and at logon, at most one per 8 hours; the icon and the window show the same time. After it: a message box that
   full protection is on, the window says Armed, and the list can still be reviewed.
7. The same with an empty list. Expected: within 10 minutes one message box that full protection is on.
7. Uninstall, install again and answer `A`. Expected: Armed at once.

## 3aa. Setup window (manual, clean VM or Windows Sandbox)

Build with `tools\installer\build-installer.ps1` (`-WorkingTree` for uncommitted code) and copy the exe into the VM.

1. Start it: UAC asks, the window opens dark. Switch to Light and back: every text stays readable.
2. Install with 7 days of learning. While it runs, try to close the window: it stays open and says why.
3. The last page says "SpyCut is running" and names the Restore shortcut that is on the Desktop.
4. Close it. `%ProgramData%` has no `SpyCut-setup-*` folder left.
5. Start it again: it offers to keep the current mode, and "Uninstall...". Change only the quarantine option:
   mode and whitelist stay.
6. Uninstall with "Keep the alert reports" on: only the reports folders are left in `%ProgramData%\SpyCut`.
7. Install again and double-click the SpyCut shortcut several times meanwhile. Expected: one message that SpyCut is being
   installed or updated, not one per click. After the install, two double-clicks open one window.
8. `SpyCut-Setup.exe /quiet /mode:test /log:<file>`: no window, exit code 0, the installer's output is in the file. (CI does this and the uninstall on every push: `tests\e2e\Invoke-SetupE2E.ps1`.)
9. Update with the SpyCut window open: the installation ends without "could not be prepared", and a note says that the window has to be opened again. Uninstall with the window open: it closes, and `%ProgramData%\SpyCut` is gone.

## 3b. A lockdown that cannot be undone by accident (manual, clean VM)

CI runs these steps with a TEST-NET-only scope. On a VM, check that real traffic stays blocked.
Trigger a lockdown as in §3 step 2, then, from an elevated prompt, one at a time, each time
checking with `curl.exe -m 5 https://example.com` (must fail) and `ping 127.0.0.1` (must work):

1. `netsh advfirewall set allprofiles state off`. Expected: a message box *"Something just tried
   to turn the network back on ..."*; the profiles are on again within a second.
2. `netsh advfirewall reset`. Expected: the network stays blocked; the SpyCut rules are back.
3. `netsh advfirewall firewall set rule group="SpyCut" new enable=no` 20 times in a loop.
   Expected: blocked throughout, **one** message box (the next one, after 30 s, says how many
   attempts happened meanwhile), all attempts listed in the report under "5a.".
4. `netsh wfp show filters` writes `filters.xml`: it contains the `SpyCut block ...` filters.
5. `sc.exe stop bfe` / `sc.exe stop mpssvc`. Record whether Windows allows it, and if it does,
   whether traffic stays blocked and the services come back.
6. Reboot during the lockdown. Expected: blocked from the first second after logon (start the
   `curl` loop from a Startup-folder script to catch an early window); the guard's heartbeat
   in `status.ps1` shows *guarding a lockdown*.
7. Stop the watcher task, run step 1 again, wait for the watchdog (≤ 5 min). Expected: the
   profiles are on again and a tamper report explains it.
8. **Restore network** in the Restore window, then `emergency-restore` after a new lockdown,
   then `uninstall.ps1` after a third. Each must bring the network back at the first try, with
   no message box and nothing re-blocked.

## 3ba. If SpyCut itself is stopped (manual)

What the automatic run cannot show. Do it on a real PC or a VM that can sleep, in Test or Learn mode.

1. Restart Windows. Shut it down with Fast Startup on (the default) and start it again. Let it sleep for more than
   10 minutes, also overnight. Install an update of Windows. **No** report about a stopped SpyCut may appear.
2. After each of these, `status.ps1` and the Restore window must say "Sensors verified at ..." within about 5 minutes.
3. End the watcher's `powershell.exe` in an elevated Task Manager. Within 5 minutes (often one): a message box, a report that names the
   last sign of life, and a new watcher.
4. Turn the power off without shutting down (VM: "power off"). No alert after the start.
5. Reinstall over a running SpyCut. No alert.
6. In an elevated prompt: `auditpol /set /subcategory:"{0CCE921D-69AE-11D9-BED3-505054503030}" /success:disable`. Within seconds a message box and
   a report; `auditpol /get /subcategory:"{0CCE921D-69AE-11D9-BED3-505054503030}"` shows *Success* again. CI does the same.
7. Work normally with something heavy (a game, a big update, a compiler) for an hour. A report "SpyCut sees events late" is allowed,
   but should be rare; note it if it comes. The network must stay on. `lagP95Ms` and `lagMaxMs` in
   `%ProgramData%\SpyCut\data\heartbeat.json` show the delay of the events.

## 3c. Telegram started on a copy of the session (manual, Test mode)

With Telegram Desktop logged in and SpyCut in **Test** mode, as your normal user:

```powershell
powershell -ExecutionPolicy Bypass -File .\tests\sim\sim-telegram-copy.ps1
powershell -ExecutionPolicy Bypass -File .\tests\sim\sim-telegram-copy.ps1 -Workdir
```

It copies only `key_datas` into a temp folder, starts a harmless program named Telegram.exe
on the copy (next to it, or with `-workdir`), and deletes the folder. Expected per run: a report
"powershell.exe read Telegram Desktop ..." (the copy step) and one "... was started on a COPY of
your Telegram session ..." naming the temp folder. Starting your real Telegram, also with
`-workdir` pointing at its real folder, must raise nothing. CI runs the same with a dummy session.

## 3d. Browser on a copied profile (manual, Test mode)

```powershell
powershell -ExecutionPolicy Bypass -File .\tests\sim\sim-chrome-debug.ps1
```

It copies only Chrome's key file, starts Chrome invisibly on the copy with a debugging port and deletes the copy. Expected: a report about the read and one about
the browser on a copy of your profile, naming each other. Then, with no report expected: click links in Telegram, Discord and a mail program; start a
Playwright or Puppeteer script; use two Chrome profiles.

## 3da. SSH keys (manual, Test mode)

```powershell
powershell -ExecutionPolicy Bypass -File .\tests\sim\sim-read-ssh-key.ps1
```

It makes a key of its own in your `.ssh` folder and deletes it afterwards. Expected: exactly one report, about `powershell.exe` and "SSH keys", none about `ssh-keygen.exe`.
Then, with no report expected: `git fetch` over SSH, `ssh` to a server, GitHub Desktop, PuTTY or WinSCP with a key, a remote folder in VS Code and in a JetBrains IDE.

## 3e. Status icon (manual)

1. After the install the icon is behind the arrow with the others. Drag it onto the taskbar: it stays there, also after a restart of Windows. Drag it back: it stays behind the arrow.
   After an update from 1.1 - 1.2.1 it is behind the arrow from the next logon on.
2. Hover: what it says fits the state. Left click: UAC, then the window. Right click: **Open SpyCut** and **Reports**, nothing to exit.
3. End `SpyCut.Tray.exe` in the Task Manager: it is back within about 10 seconds.
4. Run a simulator in Test mode: the icon turns red within seconds, and is no longer red after you opened the window.
5. Elevated: stop the `Watcher` and disable the `Watchdog` task: red within 3 minutes. Reinstall afterwards.
6. A second user (fast user switching) has an icon of their own. Uninstall: the icon is gone.

## 3g. Autostart page (manual)

1. Open SpyCut > **Autostart**. The saved list is there at once. If it is older than a few minutes, or after **Refresh**, a line moves and the number of checked signatures goes up; the window can be used meanwhile.
   Before the first look since SpyCut was opened, the time and **Refresh** are amber; the line blinks during the look; afterwards the time is grey and the button blue.
   A click on an entry opens it, a second click on its head closes it. Marking text in the details draws no blue frame.
2. Add an unsigned program to `HKCU\...\Run` > **Refresh**: it is under **New** with today's date. Give its file an older date and refresh: the date stays.
3. Turn it off in the Task Manager > **Refresh**: it is gone from the list. Turn it on again: the date is that of today. Remove the entry.
4. Click **Appeared**, **Name**, **Signed by**, **Starts as**: all lists follow. Fold and unfold each.
5. Log off and on: `logs\` has a line `autostart: N entries`.
6. An unsigned test program in `HKCU\...\Run`, running: the line says *Running*. **Actions** > **Freeze**: *Frozen*, the program does not react; **Unfreeze**; **End now**: *Not running* within a second.
7. **Turn off autostart**: gone from the list, "Disabled" in the Task Manager. **Delete...** > **Cancel**: nothing happens; > **Delete**: file gone, on the Quarantine page with **Put back**, which brings file and autostart back.
8. A service that is not part of Windows: **End now** stops it. A part of Windows: only **Open file location** is available, and the Explorer it opens has no administrator rights.
9. The button next to **New**: 3, 7, 30 days, then an own number (Enter and **Show**): signed and unsigned entries of that time move up, the others go back to their lists. Close and open SpyCut: the number is still there.
10. **I know this** on an unsigned entry: it moves to *Not signed, but you know it*, the number on the tab goes down. Change one byte of its file > **Refresh**: back under *To check*, *Changed, not signed*.
11. The list **SpyCut** has its own tasks only. A task of your own named "SpyCut something" is not in it.
12. Taskbar set to hide itself, SpyCut maximized (button, double click on the title, Win+Up; on each screen): the taskbar comes out at the edge, the button shows two squares. With a taskbar that is always there, the window ends above it. The same with `SpyCut-Setup.exe`.
13. Click through the window, also after typing: no blue frame. Tab: the frame shows and moves; a click removes it.
14. **Drivers, signed**: a driver you know (graphics card, VPN) is there with its maker, *Running* if it is in use. Compare a few with `driverquery /v`. **Actions** offers only the folder. After an update from 1.3.2 the old drivers are not under **New**.

## 3f. Recording (manual, clean VM or Windows Sandbox)

1. The red dot at the top right > choose a normal signed installer > tick > **Start and record**. The administrator prompt of the installer looks as usual. Install, start the app, use it, **Stop and show result**.
   The verdict is not red. **INTERNET** lists the servers it contacted, with times and programs. The taskbar button of the window has the SpyCut icon, not PowerShell's. Note size of `events.jsonl`, time and lost events (`summary.json`) for docs/DETAILS.md.
2. `tests\sim\New-TestInstaller.ps1` builds a harmless dubious installer: yellow, with the Run key, the scheduled task, the unsigned program and the unreadable PowerShell command. Undo: `-Remove`.
3. **I will start it myself**: start it from Explorer within 5 minutes. Not started: the window says so.
4. An `.msi`: the files the Windows Installer service wrote are in it.
5. Restart Windows while recording: Windows shows "SpyCut is saving the recording", then restarts; the recording is in the list.
6. Close the window while recording: it asks. **Save a copy to share**: no name of yours in the ZIP.
7. In Armed mode, record a simulator that reads passwords (section 2): it is stopped, the network is cut, the Network page shows it, and the verdict is red.
8. An installer that opens a web page at the end: the browser is listed as "not followed", and nothing you do in it afterwards is in `events.jsonl`. Start the app from its new icon: "opened from the desktop", not yellow.
9. A `.ps1` that contains only `exit`, several times: either it is recorded, or the window says that it had ended before SpyCut could follow it. Never "was not started".
10. Record, minimize the window, trigger an alert (section 2): the icon next to the clock stays red until the window is in front again.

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

* Compare section 3a of the report ("Did anything leak?") with the sink's number. The report may count a little more (data handed to
  Windows but not delivered any more), never less.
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
Expected: a **low**-severity report ("one browser read another browser's saved data"); no kill and
no lockdown. Record where Edge keeps this setting on the build you tested (still unverified,
see `docs/TARGETS.md`).

## 7a. Reads with backup semantics (administrator stealers)

A stealer running as administrator can open any file "for backup" (`SeBackupPrivilege` +
`FILE_FLAG_BACKUP_SEMANTICS`). This checks that such reads still write event 4663, so the file
sensor sees them. The probe uses its own dummy files under `%TEMP%`, gives each one an audit entry
and deletes them at the end; no real profile is touched.

```powershell
# elevated; SpyCut in Test mode or not installed (it refuses Armed and Learn unless -AllowArmed)
powershell -ExecutionPolicy Bypass -File .\tests\sim\sim-backup-read.ps1
```

Expected: `AUDITED`, with one 4663 (mask `0x1`) for each case: `control` (plain read), `backup`
(the DACL grants the read anyway) and `backup-only` (only SYSTEM in the DACL, so the privilege is the
only way in). In Test mode a single report names `powershell.exe` (the three reads are one
incident). `GAP` (exit code 1) means backup reads bypass the file sensor. `INCONCLUSIVE` (exit code 2)
means the plain read got no 4663: File System auditing is off, or retry with `-WaitSeconds 20`.

Result on Windows 11 (December 2026): `AUDITED`, all three cases.

## 7b. Reads from a shadow copy (administrator stealers)

A stealer running as administrator can make a shadow copy of the drive and take the files from there. This checks whether
Windows still writes event 4663 for a file in the copy. The probe uses its own dummy files under `%TEMP%`, makes one shadow
copy and deletes exactly that one again.

```powershell
# elevated; works in every mode, SpyCut can stay on
powershell -ExecutionPolicy Bypass -File .\tests\sim\sim-shadow-read.ps1
```

In Armed and Learn mode it only asks for the attributes of the dummy files. Windows audits that the same way, and SpyCut ignores
it, so nothing is killed or blocked. In Test mode and without SpyCut it reads the contents.

`AUDITED` (exit code 0): shadow copies made after the install are no blind spot. `GAP` (1): they are one. `INCONCLUSIVE` (2): no
conclusion, the line says why. The case `older` (a snapshot from before the file had its audit entry) is expected to show no event.
Deleting a shadow copy is also what ransomware does, so an antivirus may object; the probe then says how to delete it by hand.

Result on Windows 11 (December 2026): `AUDITED`, measured with the attributes (mask `0x80`), SpyCut in Armed mode. The case `older` showed no event, as expected.

## 7c. Who reads the drive past the file system?

A program running as administrator could read `\\.\C:` directly and find the files by itself; SpyCut does not see that. Before anything is
built against it, `tools/Measure-RawDisk.ps1` checks whether the event source `Microsoft-Windows-Kernel-File` shows such reads, and counts
which programs do it on a normal PC. It blocks and changes nothing, and works next to SpyCut in every mode.

```powershell
# elevated; use the PC as usual meanwhile, Q ends it early
powershell -ExecutionPolicy Bypass -File .\tools\Measure-RawDisk.ps1 -Minutes 10
```

The first two lines are a test: the probe reads 4 KB of a drive and of the first disk itself. `NOT VISIBLE` (exit code 1) means the
source is no use for a sensor. In the table, `Read` counts; `Opened` alone is mostly a question for the size of the drive. A drive that a program
had opened before the start is not seen.

Result on one Windows 11 PC (December 2026), so only a first impression:

* The source shows both, direct reads of a drive and of a whole disk.
* 10 minutes of normal use: 4 programs opened a drive as a whole (232 times), all from Microsoft or Windows itself. **None of them read from it.**
* A shorter run (36 seconds), with `defrag C: /A` started meanwhile: 10 opens with reads, all by parts of Windows.
* Cost of watching: about 11,000 events per second, 1.7 % of one processor core, no events lost.
* Not covered: backup programs, disk tools and antivirus scans from other makers. They are the likely false alarms.
* Windows refused direct reads of the system drive (error 50) only to programs started from inside a packaged (MSIX) app, here a terminal in such an app.
  The same read from outside worked, and the disk under the drive could be read from both. So it is no protection, and the probe is best started from a normal window.

## 8. Field test: 48 h on your own PC (false positives, soak, restarts)

The best soak is a real PC in normal use. `tools/FieldTest.ps1` runs SpyCut in **Test mode**
(nothing is killed, the network is never cut, nothing is quarantined) for about two days and
collects everything needed to judge it. CI runs the tool's whole life cycle on every push
(`tests/e2e/Invoke-FieldTestSmoke.ps1`), so it should not fail on day two.

```powershell
# elevated
powershell -ExecutionPolicy Bypass -File .\install.ps1 -Mode Test
powershell -ExecutionPolicy Bypass -File .\tools\FieldTest.ps1 -Start
# ... use the PC for about 48 hours ...
powershell -ExecutionPolicy Bypass -File .\tools\FieldTest.ps1 -Report
powershell -ExecutionPolicy Bypass -File .\tools\FieldTest.ps1 -Stop
powershell -ExecutionPolicy Bypass -File .\uninstall.ps1
```

What it does:

* **Samples** (SYSTEM task, every 10 min and at startup): watcher alive, memory, handles, CPU,
  4663/4688 rates, dropped events, audit policy, armed targets, re-armed SACLs, Security log
  size and how many hours of history it still holds, the Security-log flush, new reports, new
  tamper reports, WARN/ERROR lines of the SpyCut log, updates that were verified and resumed.
* **Probes** (a task as the logged-on user, 5 min after each logon and every 8 h): a tiny
  unsigned test program reads 4 KB of one monitored file, once, locally, like a stealer would.
  SpyCut must report every probe. A missed probe means the tripwire was blind at that time.
  Each probe shows a SpyCut message box: that one is expected.
* **Report**: FAIL items (missed probe, watcher down, audit policy off, dropped events, flush
  stopped, a lockdown in Test mode), items to look at (every detection that is not a probe,
  memory or handle growth, unexpected watcher restarts, ERROR lines, a Security log that
  holds less than a day), probe latency, and one line of numbers for docs/DETAILS.md.

While it runs, use the PC as usual and try to include: the browsers you use (with a browser
update if one comes), Telegram, Discord, WhatsApp, Steam, password managers, backup and cloud
sync, Windows Update, sleep, and **at least one restart**. Note anything SpyCut did that
surprised you, with the time.

All data stays in `%ProgramData%\SpyCut-FieldTest` (Administrators only). The report contains
paths and program names from your PC: share it privately, never commit it. Only the numbers
line goes into docs/DETAILS.md.

`tools/Measure-Soak.ps1` remains for a quick RAM and event-rate measurement on its own.

## 9. Defender and Smart App Control

* Defender: record any detection or block during install, the E2E test, the simulators and
  the Restore window. Check Protection history.
* Smart App Control (Windows 11, clean install with SAC **on**). It may block the locally
  compiled `SpyCut.Core.dll`. If it does, install falls back to compiling at start
  (`core.loadMode = inmemory` in `config.json`, `status.ps1` shows it). That fallback
  probably fails too: Windows PowerShell 5.1 compiles through `csc.exe` into a temporary,
  unsigned DLL in `%TEMP%`. Record which case
  happened, and whether the in-memory fallback is allowed.

## 10. Demo GIF

Record it in a clean VM, 15 seconds:

1. the simulator runs;
2. its window dies;
3. the alert box appears;
4. the `SpyCut reports` shortcut on the Desktop opens a folder with the report;
5. the shortcut opens the Restore window;
6. the network is back.

Show no user name or host name (use a neutral VM account name and host name).

## Recording results

Fill the measurements table in docs/DETAILS.md:

* E2E: median and p95 latency, and the number of trials;
* exfiltration race: bytes after the read (median and maximum), and the answers for the child
  and the bystander;
* 4663 events per minute during normal browsing;
* watcher RAM over 48 h;
* Defender and Smart App Control results.

Numbers only: no paths, names or addresses.
