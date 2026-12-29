# Changelog

One section per version. GitHub Actions copies it into the release of that version, so a version without a section here cannot be released.

## 1.3.7

* **Microsoft Defender blocked the setup of 1.3.6 on download** as `Trojan:Win32/Wacatac.H!ml`. That is a false alarm: an estimate made by a computer for that one file. The protection is the same as in 1.3.6, only the setup file is a new one.
* The file properties of the setup now say who makes it, what it does and where its source code is.

## 1.3.6

* **The program behind the thief is found more often.** Malware likes to let Windows' own tools do the reading: it starts PowerShell, and PowerShell starts a copy tool. SpyCut stopped the tool and cut the network, but the malware behind
  it went on running. Now SpyCut looks through PowerShell, cmd and similar tools and stops the unsigned program that started them, together with the tools in between. This also works if the tool had already finished.
* **Program Files and the Windows folder protect no new malware any more.** A program you once allowed to run as administrator can put itself there. An unsigned program that appeared there in the last 30 days is now stopped as a loader and moved
  to quarantine like one from your own folders. Parts of Windows, Store apps and signed programs are never moved.
* If this hits a program you trust, **False positive** in the SpyCut window puts it back.
* **Fixed: the setup could stop with an error** if Windows could not open the registry of one of the other users of the PC. That user is skipped now.
* **No message box any more when a browser reads a short-lived file of another browser**, as Firefox does with Chrome. The report is still written, and the box still comes when passwords or cookies are read.

## 1.3.5

* **Learning mode ends by itself.** When the days you chose are over, SpyCut asks you about the signed programs it recorded and names the time, two days later, at which it switches to full protection. Until then it reminds you
  once a day and when you sign in. If it recorded nothing, it switches at once and tells you. Before, it stayed in learning mode until you thought of it.
* It still trusts nothing without you. A program you did not decide about, your backup for example, is stopped after the switch; the list stays open for review.
* If your learning time ran out before this update, the two days start with the first message.
* **Fixed: Yandex Browser installed in Program Files was stopped** and the network cut, because SpyCut knew it only in the folder of the user. It is recognised in Program Files now.
* An app in a folder SpyCut does not know is recognised by the name of its program and its publisher, if only administrators can change that folder. This covers all browsers with a known publisher, and Telegram.
* Learning mode no longer stops an installed, signed program because a file it read was gone a moment later. It is recorded like any other. PowerShell and similar tools are still stopped.
* The report names the file that was really read. Before, it could name a protected file of the same folder instead.

## 1.3.4

* **About SpyCut** closes with a click on the title bar, too. Before, only a click below it worked.
* The record button has its first size and place back: larger, level with Dark and Light.
* **Fixed: SpyCut could stop itself.** If something in the autostart named a file with passwords, for example a scheduled task whose program is gone, the look at the autostart opened that file to check its signature. The guard took this for a theft, ended the setup and cut the network.

## 1.3.3

* **The Autostart page shows drivers**, in two lists of their own: **Drivers, not signed** and **Drivers, signed**, with their maker, the date they appeared and whether they are loaded. A new one also shows up under **New**.
  A signed driver in a folder where every program can write counts as suspicious: malware brings such drivers along. The drivers of Windows itself are only counted.
* The record button is drawn evenly and sits closer to Dark and Light.
* A maximized window can be pulled down from the very top of the screen. An invisible border for resizing was in the way there and at the sides; it is gone while the window is maximized, and so is the thin line around it.

## 1.3.2

* **New page Autostart:** what starts by itself on your PC, with the date it appeared. Newest on top; a click on a column heading sorts by name,
  signer, kind or date. A click on an entry shows the file and the command.
* Five lists: **New** (the last 24 hours, or as many days as you choose), **To check** (not signed), **Not signed, but you know it**, **Signed**, and SpyCut's own tasks.
* **I know this** moves an unsigned program out of the way. It is no permission to read passwords, and if the file changes, it has to be checked again.
* It shows **what is running right now**, and **Actions** for each entry: open the folder of the file, freeze and unfreeze, end, turn off the autostart, delete. A deleted file goes to quarantine and can be put back from there.
  Parts of Windows and SpyCut itself are protected.
* SpyCut looks at every sign-in and once a day, so it knows when a new entry came. **Refresh** looks at once and shows how far it is; until a look was made since you opened SpyCut, the button and the time stand out. For entries older than this version, the date is an estimate.
* An update works while the SpyCut window is open; the setup says that the window has to be opened again. Uninstalling closes the window.
* The setup shows its notes in full: what Microsoft Defender found is named, each threat once, and technical errors are under "Show details".
* A maximized window leaves a taskbar that hides itself reachable, and the button at the top shows that the window is maximized. **Signed** and **SpyCut** are folded when you open the page; a search opens all lists.
* No blue frame any more around what you clicked. It only shows while you go through the window with the Tab key.
* **Recording is now the red dot** at the top right, next to Dark and Light. It blinks while a recording runs.

## 1.3.1

* **The open SpyCut window follows what happens.** A new alert, the cut network, a restored network or another mode shows up by itself within a few seconds. Before, the window went on saying that the network
  was not blocked until you clicked it, and some changes only appeared after opening it again.
* If a new alert comes while the window is open, or the network is cut again, "I have read the report" has to be ticked again. The tick for an older alert used to stay.

## 1.3.0

* **SSH keys are protected.** SpyCut watches the private keys in the `.ssh` folder of every user, whatever they are called, and new ones from the moment they are made. Public keys, `config` and `known_hosts`
  are left alone. A program that has no business there is killed and the network is cut, as for passwords.
* These may read them: the OpenSSH of Windows, Git for Windows, GitHub Desktop, PuTTY, WinSCP, FileZilla and the JetBrains IDEs. Other SSH programs raise an alert; learning mode records signed ones.
* If your Git is installed only for you (in `AppData` or with Scoop), SSH keys are **not** watched: its `ssh.exe` is unsigned and anybody could swap it. The summary of the installation says so.
* The report tells you what to do about stolen keys.
* Fixed a false alarm: a genuine program whose signature was not known yet, for example right after an update, could be reported as "tampered or wrongly signed" and the network cut.
* `install.cmd` no longer opens an empty window first: it says that Windows asks for administrator rights and that the installation continues in a new window. `SpyCut-Setup.exe` shows no console at all.

## 1.2.2

The first release with a ready-made setup program. SpyCut watches the files in which browsers, messengers and wallets keep passwords and sessions. If a program that has no business there
reads them, SpyCut kills it, cuts the network, moves it to quarantine and writes a report.

* **Protection:** Chrome, Edge, Brave, Opera, Vivaldi, Yandex, Firefox, Telegram, WhatsApp, Discord, Signal, Steam and wallets; also browsers started with switches that let another program read the cookies.
* **Signed programs, too:** a hijacked app, such as Discord, that reads the data of your browser, another messenger or a wallet is killed and the network is cut, however genuine its signature is.
* **Learning mode** (the preset): learns which signed programs on your PC read such data. Unknown unsigned programs and scripts are stopped from the first minute.
* **Did anything leak?** Every report says how much the program had sent, and where to.
* **Recording:** start any installer or program from the **Record** page and see what it really does. New in this version: everything about the internet is in one section, with servers,
  amounts, times and programs.
* **Icon next to the clock.** New in this version: it stays behind the arrow with the others, unless you drag it out.
* The SpyCut window now has its own icon on the taskbar.

In daily use on real PCs: 4 days of normal use on the developer's own PC without a false alarm. SpyCut does not replace an antivirus program, and nothing stops every thief. Please read the limits in the README.
