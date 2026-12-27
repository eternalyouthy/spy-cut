<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/logo/spycut-lockup-dark.svg">
    <img src="assets/logo/spycut-lockup.svg" alt="SpyCut" width="240">
  </picture>
</p>

# SpyCut

SpyCut protects your passwords on Windows from infostealers such as Lumma, RedLine or Vidar. It watches the files in which browsers, messengers and wallets keep passwords, cookies and logins. If a foreign program reads them, SpyCut:

1. **kills it** and moves it to quarantine if it is unsigned,
2. **cuts the network**, so that nothing more gets out,
3. **tells you** what was read, by whom, and how much was sent afterwards.

You turn the network back on yourself, with one click after reading the report.

Free, open source, no telemetry. SpyCut never goes online.

> Status: version 1.3.5. In daily use on a few real PCs.

## Install

Windows 10 (22H2) or Windows 11.

1. Download **`SpyCut-Setup.exe`** from the [latest release](https://github.com/eternalyouthy/spy-cut/releases/latest) and start it.
2. Choose **learning mode** for the first days.

The file is not code-signed, so SmartScreen may warn: **More info** > **Run anyway**. If Windows blocks it completely, download the source code from the same page, unpack it and double-click `install.cmd`.

The same file updates SpyCut and uninstalls it.

## Modes

| Mode | Unsigned programs and scripts | Signed programs SpyCut does not know |
|---|---|---|
| **Learn** | stopped, network cut | only noted; you decide later which ones to trust |
| **Armed** | stopped, network cut | stopped, network cut |
| **Test** | only reported | only reported |

Start with Learn: it finds your backup, antivirus or sync program before Armed would stop it. When the days you chose are over, SpyCut asks you about the programs it noted and switches to Armed by itself two days later (at once if it noted none).

## What it protects

* **Browsers:** Chrome, Edge, Brave, Opera, Opera GX, Vivaldi, Yandex, Chromium, Firefox, LibreWolf, Waterfox, and wallet extensions such as MetaMask
* **Messengers:** Telegram, WhatsApp, Discord, Signal
* **Wallets:** Exodus, Electrum, Atomic, Armory, Bitcoin Core
* **Other:** SSH keys, Steam, FileZilla, OpenVPN, WireGuard

Each app may read only its own data. If Discord reads your browser passwords, it is stopped, too, signed or not.

## After an alert

Open **SpyCut** on your Desktop, read the report, tick "I have read the report" and choose:

* **Restore network**, or
* **False positive: trust this program**, if you know it. This brings it back from quarantine, too.

If the report says that data was sent, change your passwords **from another device** and end your other sessions in Telegram, Discord and Google.

If the window does not open, start `emergency-restore.cmd` in `C:\ProgramData\SpyCut\app`. It works offline.

## Also in the window

* **Autostart:** everything that starts with Windows, what is new and what is not signed.
* **Recording** (the red dot): start an installer through SpyCut and see what it really did: files, autostart, connections. This is not a sandbox: the program really runs.

## What it cannot do

* **It does not replace an antivirus.** Keep Microsoft Defender on.
* **It acts right after the first read**, usually within a fraction of a second. Something may already be gone by then; the report shows how much was sent.
* **It does not stop everything:** malware with administrator rights that targets SpyCut, malware in the Windows kernel, or code hidden inside your running browser.
* **A network cut also ends Remote Desktop**, TeamViewer, AnyDesk and the like. Remote Desktop from your own network can stay open: there is an option for it in the setup.

## What it changes in Windows

SpyCut turns on Windows' own logging of file reads and program starts, and adds background tasks, firewall rules, a folder in `C:\ProgramData\SpyCut` and two Desktop shortcuts. Uninstalling removes them. [The full list](docs/DETAILS.md#what-install-changes-on-your-system)

## More

[All details and limits](docs/DETAILS.md) · [Design decisions](docs/DECISIONS.md) · [Changelog](CHANGELOG.md) · [Contributing](CONTRIBUTING.md) · [License: AGPL-3.0](LICENSE)
