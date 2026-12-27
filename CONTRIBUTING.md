# Contributing

## Privacy first

This repository is public. **Nothing from your own machine may end up in it.** That
includes your user name, computer name, SIDs, real paths, installed apps, process lists,
scan results, logs, reports, IP addresses and email addresses.

* The code writes runtime data only to `%ProgramData%\SpyCut` and refuses to write
  under its own folder. Don't work around that.
* Test fixtures are synthetic. Use placeholders such as `TESTPC\alice`,
  `S-1-5-21-1111111111-2222222222-3333333333-1001` and `C:\Users\<user>\...`. Never
  capture fixtures from your own PC.
* Example reports and screenshots are fabricated, or made in a clean VM.
* If you share logs or reports in an issue, redact them first.

### Leak guard

Install the opt-in pre-commit hook once per clone:

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File tools\install-hooks.ps1
```

It runs `tools\check-privacy.ps1` on staged files and blocks the commit if it finds any of
these:

* your user name, computer name or domain;
* your SID, profile path or OneDrive path;
* `C:\Users\<real name>`;
* private IPv4 or MAC addresses;
* email addresses outside an allow-list.

CI runs the same generic checks on every push and pull request. The rare line that really
needs such a literal (for example the RFC 1918 ranges used for LAN exemptions) can carry
the marker `privacy-ok` in a comment.

### Commit metadata

Your commit email is public. To keep your real address out of it, use your GitHub noreply
address:

```powershell
git config user.email "<id>+<username>@users.noreply.github.com"
```

## Code rules

* Target Windows PowerShell 5.1 with no third-party modules. Use .NET Framework classes and
  P/Invoke in `src\Core\*.cs` (compiled locally at install).
* Language-independent: refer to accounts by SID (`S-1-5-18`, `S-1-5-32-544`, …) and to
  audit subcategories by GUID, never by localized name. Never hardcode `C:\`.
* Treat every event field, path and registry value as untrusted. Never pass one to
  `Invoke-Expression` or into a command string. Escape anything that goes into XML or UI.
* New apps go into `src/targets.json` (see `docs/TARGETS.md`), not into code. Mark an entry
  `"verified": false` until you have checked it on a real current install.
* Record non-obvious choices in `docs/DECISIONS.md`.

## Releases

Raise the version in `src/Setup.psm1` and in the status line of the README, and add a section to `CHANGELOG.md`. Once that is on `main` and all checks have passed, GitHub Actions
builds `SpyCut-Setup.exe` and publishes the release. A version that is out is never changed.

## Tests

```powershell
Invoke-Pester -Path tests
```

The tests use Pester 3.4 syntax (`Should Be`), so the version that ships with Windows is
enough.

* Tests that change the system (audit settings, the Security log, the end-to-end test) run only elevated **and** with `SPYCUT_E2E=1`. CI sets this on its throw-away runner.
  All tests, also the manual ones: [docs/TESTING.md](docs/TESTING.md).
* To debug the watcher, stop the `Watcher` task and run `Watcher.ps1 -Console` elevated in `%ProgramData%\SpyCut\app\src`.
* Logo: the sources are in `assets/logo` and `src/LogoGeometry.psd1`, see [docs/LOGO.md](docs/LOGO.md).
