# Changelog

One section per version. GitHub Actions copies it into the release of that version, so a version without a section here cannot be released.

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
