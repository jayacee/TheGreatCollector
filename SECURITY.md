# Security policy

TheGreatCollector runs as LocalSystem, reads everything a process does, and holds the result. A
flaw in it can expose a whole machine's activity, or give an attacker a SYSTEM service to aim at.
Please report security issues privately.

## Reporting a vulnerability

Use **[GitHub private vulnerability reporting](../../security/advisories/new)** (the repository's
*Security* tab, then *Report a vulnerability*). Please do not open a public issue, discussion or
pull request for a security problem.

Include as much of this as you can:

* the component (service, driver, client, viewer, scripts) and the commit or release;
* the impact: what an attacker gains, and from what starting position (remote, local user, administrator);
* steps or a proof of concept to reproduce it;
* any suggested fix.

You should get an acknowledgement within a week. Fixes are developed in a private advisory and
released with credit to the reporter, unless you prefer otherwise.

## Scope

In scope, for example:

* gaining access to the telemetry pipe or spool without being SYSTEM, an administrator or a member of
  `TheGreatCollector Readers`;
* breaking the secure channel: impersonating the service, decrypting or modifying frames, or replaying them;
* code execution or privilege escalation through the service, the driver or the parsing of events,
  packets or files;
* crashes of the service or driver that a non-administrator can trigger (denial of service);
* the viewer or client mis-parsing hostile telemetry in a way that executes code.

Out of scope:

* an administrator disabling, tampering with or reading the sensor. Administrators control the machine;
  the user-mode build documents this limit (`docs/BLUEPRINT-USERMODE.md` §7.3);
* activity the sensor does not see because of a known, documented coverage gap (these are welcome as
  ordinary issues);
* the test-signed driver build being loadable only with test signing enabled.

## Responsible use

This software is for monitoring systems you own or are authorised to monitor: building detection
baselines, security research, incident response and education. Its output includes file contents,
network payloads, command lines and script text, which can contain credentials and personal data.

* Get the authorisation, and give the notice, that your jurisdiction and organisation require.
* Protect captures like any other sensitive data: restrict access, encrypt them at rest, and delete
  them when you no longer need them.
* Do not run the test-signed driver build outside a test VM.
