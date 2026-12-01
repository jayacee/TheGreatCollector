# Contributing

This project is not actively being maintained - please fork this repository for any further development. 

This page is for recommended guidelines for contributing to this project.

## Setting up

You need Windows 10 or 11 x64 and Visual Studio 2026 with *Desktop development with C++*. The .NET
SDK is optional (the viewer also builds with Visual Studio's Roslyn compiler). The WDK is only needed
for the kernel driver.

```powershell
.\build.ps1 -UserMode                      # service, client and viewer -> .\dist-usermode
.\tests\build-tests.ps1                    # offline self-tests (no elevation)
.\viewer\bin\TgcViewer.exe .\samples\sample-capture.jsonl
```

Testing against a live sensor needs an elevated shell. Use a VM or a machine you don't mind
monitoring. `dist-usermode\diagnose-usermode.ps1` installs the build you just made, captures a minute
of telemetry with known self-test actions, and leaves everything in `dist-usermode\diag-*`.
**Never attach those captures to issues**: they contain your machine's activity. Describe what you
saw, or reproduce it with a synthetic capture like `samples/sample-capture.jsonl`.

## Rules for changes

**The wire protocol (`common/tgc_protocol.h`) is append-only.**

* Never reorder, resize or remove a field, and never reuse a record type or flag value.
* New fields go at the **end** of a struct. Readers check `Size` before reading them (see how the
  client handles `TGC_HANDLE_OP.Api` and `TargetImage`).
* The kernel driver shares the header and zero-fills records, so a new field must mean "absent" when 0.
* New record types use the next free value in their range, and need a client `TypeName`, client JSON
  output, a viewer `Columns` case and a `DisplayFilter` field entry.

**Collect, don't filter.** A collector should record what it could not capture (a flag, a `result`
code or a `coverage` record) rather than silently skip it. Reducing volume is the aggregator's job,
and its first occurrence of anything is always sent in full.

**Keep the service safe.** Anything parsed from events, packets or files is untrusted: check lengths
before reading, and never trust an offset. Hot paths (the ETW callbacks) must not block, allocate
without bound, or take a lock that a slow consumer can hold.

**Code style.** Match the surrounding code. C++20, `/W4` clean with no warnings, no new third-party
dependencies in the service. The C# viewer builds with warnings as errors. Comments explain *why*,
and cite the manifest or document when a field name or behaviour is surprising.

**Tests.** Decoders get a case in `tests/etw_decode_selftest.cpp` that builds the event with the real
manifest layout. Spool, content and packet changes go in `tests/phase2_selftest.cpp`. Viewer changes
should be checked with the automation switches (`--report`, `--screenshot`, `--filter-test`; see
`viewer/Program.cs`).
