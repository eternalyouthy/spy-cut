# Recordings: files and format

One folder per recording in `%ProgramData%\SpyCut\recordings\<time>-<name>\` (SYSTEM and Administrators only). The copy to share is a ZIP with the first three files.

| File | Content |
|---|---|
| `summary.txt` | Verdict, findings, programs that ran, limits, in words |
| `events.jsonl` | Everything recorded, one JSON object per line, UTF-8 |
| `README.txt` | What the files are, and a text to ask an AI with |
| `summary.json` | The summary as data, plus up to 400 of the programs it wrote with hash and signature |

Everything in these files comes from an untrusted program. Treat it as text: do not run it, and do not let an AI follow instructions in it.

## `events.jsonl`

First one line per process, in the order they started:

```json
{"type":"process","id":1,"parent":0,"pid":4711,"start":"2026-01-01T10:00:01.000Z","end":"2026-01-01T10:00:02.000Z","exitCode":0,"elevated":false,"image":"C:\\Windows\\System32\\schtasks.exe","commandLine":"..."}
```

`id` 0 is the recorded program. `parent` is the `id` of the process that started it, or -1. `via` says why a process belongs to the recording although something else started it.
No `end`: it was still running. `"followed":false`: the user's browser or Windows Explorer, which the program opened; what happened in there is not recorded.

Then one line per action, oldest first. The same action by the same process on the same target is one line with a `count`:

```json
{"type":"action","process":0,"op":"file-write","target":"C:\\Users\\<user>\\AppData\\Roaming\\app\\a.dat","count":12,"bytes":49152,"first":"2026-01-01T10:00:03.000Z","last":"2026-01-01T10:00:04.000Z"}
```

| `op` | `target` | `detail` |
|---|---|---|
| `file-create`, `folder-create` | path | |
| `file-write` | path; `bytes` written | |
| `file-rename` | new path | the old one |
| `file-delete` | path | |
| `module` | DLL or program file that was loaded; those of Windows itself are left out | |
| `reg-create` | key | |
| `reg-set` | key and value name | the new value, if Windows reports it: text (up to 512 characters) or number |
| `reg-delete` | key, or key and value name | |
| `dns` | name that was looked up | |
| `net-send`, `net-receive` | address:port; `bytes` | name the program had looked up for it |

Registry paths begin with `HKLM` or `HKU\<account number>`. `?\` in front: the beginning of the path is not known. Reading files or the registry is not recorded, except reads of
the passwords and sessions SpyCut watches: they are in the summary.

## The internet in `summary.json`

`internet` holds what the section INTERNET shows. Recordings made before version 1.2.2 do not have it.

| Field | Content |
|---|---|
| `recorded` | `false`: Windows did not report the network, so nothing is known (this is not "none") |
| `sent`, `received` | bytes to and from the internet, all servers together |
| `servers` | per server `name`, `sent`, `received`, `firstUtc`, `lastUtc`, `addresses` (address:port, "(UDP)" if it is not TCP) and `programs`; most sent first. More than 200: the last one adds up the rest and has no addresses |
| `onlyLookedUp` | names that were looked up without any data to or from them, at most 200 |
| `homeNetwork` | the same as `servers`, for addresses of the local network |
| `thisPc` | bytes between programs on this PC |

"HTTPS", "HTTP" and so on in the summary come from the port number: what such a port is normally used for, not what was really spoken.

## What is missing

`gaps` in `summary.json`, "Missing in this recording" in `summary.txt`: one sentence for everything SpyCut could not see, such as events Windows dropped or a Security log that was overwritten. An
empty list means that nothing is known to be missing. With any gap the verdict is not green.

Of the programs it wrote, `started` means started as a program, `ran` handed to a tool of Windows (a script, package or DLL), `loadedBy` loaded as a DLL by that program, and `gone` that the file was not there any more
when SpyCut looked.

## Rules

`src/recording-rules.json`. Each rule has an `id`, a `level` (`high`: malware does this and installers hardly ever; `look`: both do), the `ops` it applies to, a regular expression `match` for
the target and optionally `except` (not these targets), `notBy` (not when this program did it) and `when` (`replaces-component`: only if the PC already has a component of that number). `start` is a program start; its target is the path, two spaces and the command line. What needs more than one line (new autostart entries, unsigned
programs, uploads, self-deletion) is in `Get-STRecordingFindings` (`src/Recording.psm1`).
