# Samples

`sample-capture.jsonl` is a **synthetic** capture in exactly the format `TgcClient` writes. It tells a
short, fictional story, so the viewer has something to show without installing the sensor:

1. A start-up snapshot (lsass, the Task Scheduler service, Explorer).
2. A PowerShell one-liner launched from Explorer, with its script block, AMSI scan, DNS lookup,
   connection and HTTP download (packet payload).
3. The download written to `C:\Users\Public\updater.exe`, its written content and PE analysis.
4. Persistence: a `Run` key value and a scheduled task registration.
5. The tool runs, opens **lsass** for reading (an alert), is denied a thread handle, writes a file and exits.
6. AMSI flags a follow-up script (an alert), and a lookup of a non-existent domain fails.
7. Baseline noise summarised as `aggregate` records, and a `sensor_stats` record.

Every name, hash and SID is made up (`example.com` and its public address, a private LAN address, a
placeholder SID). The flagged script calls a fictional cmdlet and the AMSI verdict is synthetic, so
the file contains nothing that antivirus software should react to.

```powershell
.\viewer\bin\TgcViewer.exe .\samples\sample-capture.jsonl
```

Try these display filters: `alert`, `proc == powershell.exe && (dns || http)`, `type == script`,
`registry && class == 1`, `agg`.

Please don't add real captures here. They contain a machine's file contents, commands and network
traffic.
