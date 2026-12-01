# Changelog

All notable changes are listed here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and the project uses [Semantic Versioning](https://semver.org/). The wire protocol is append-only:
a reader built for an older version keeps working with newer records.

## [Unreleased]

## [0.1.0] - 2026-12-01

The first public release.

### Sensor (user-mode build)

- Kernel ETW backbone: processes, threads, images, file I/O with status, registry (Kernel-Registry
  provider with full key paths, and written values read back), TCP/UDP connections and per-packet
  metadata. Capture tiers per process, and `coverage` records saying what could not be collected.
- File content: read ranges re-read, written ranges read at close, whole-file SHA-256. Runs within an
  I/O budget, and never touches network shares, devices, cloud placeholders or the collector's own files.
- NTFS change journal reader that resumes across restarts and reports gaps.
- Packet capture through the in-box NDIS provider (Ethernet and native 802.11), with payload
  attributed to the owning process.
- Decoded ETW: handle access (`handle_op` with the target's image), PowerShell script blocks and AMSI
  scans (`script`), DNS lookups attributed to the requesting process (`dns`), and scheduled tasks (`task`).
  Network connections carry the remote host name.
- Aggregation of repeated read-type events into `aggregate` records per 60 s window (2.6× less data
  in testing).
- PE analysis (hashes, imphash, signer, entropy, suspicious imports) and periodic snapshots of
  processes, modules, handles, sockets and executable memory.
- An encrypted spool while no consumer is connected. It replays to the next consumer, and anything
  queued for a consumer that disconnects goes back to the spool.

### Sensor (driver build, experimental)

- `TgcDriver.sys`: file-system minifilter, process, thread, image, object and registry callbacks, and
  WFP network capture. Unsigned; for test-signing VMs.

### Transport

- `\\.\pipe\TheGreatCollector`: local only, DACL plus token check, first-instance squatting
  protection, and an ECDH P-256 handshake signed by a pinned ECDSA identity, then AES-256-GCM.

### Tools

- `TgcClient`: reference consumer that writes JSON Lines.
- `TgcViewer`: Wireshark-style viewer with display filters, coloring rules, dissectors (DNS, TLS SNI,
  HTTP, scripts, registry data), Follow Stream, statistics, a process tree, live capture and replay.
- `diagnose-usermode.ps1`: an end-to-end check with known self-test actions.
- Offline self-tests for the spool, file content, packet parsing, the ETW decoders and aggregation.

[Unreleased]: ../../compare/v0.1.0...HEAD
[0.1.0]: ../../releases/tag/v0.1.0
