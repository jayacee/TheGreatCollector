# Documentation

| Document | What it covers |
|---|---|
| [BLUEPRINT-USERMODE.md](BLUEPRINT-USERMODE.md) | The design of the user-mode (driverless) sensor: collectors, content reconstruction, capture policy, the secure channel, protocol additions, threading, and the status and measurements of each implementation phase (§11–11c) |
| [BLUEPRINT.md](BLUEPRINT.md) | The original kernel-driver design (minifilter, callbacks, WFP), the pipe protocol and the secure channel that both builds share |
| [FEATURE-ASSESSMENT.md](FEATURE-ASSESSMENT.md) | What the data shows in practice, the ranked list of data points and viewer features still to add, and the bugs fixed along the way |

The wire format itself is defined and commented in [`../common/tgc_protocol.h`](../common/tgc_protocol.h).

The status sections record measurements from development test machines, with the dates of the runs.
They are kept as a record of how each design decision was checked.
