# Shared utilities — `src/util/`

Loaded only when working under this directory.

## The scan debug log (`scan-log.ts`, `scan-log-read.ts`)

Opt-in record of every step (who, how, timing), the exact Jelly command lines and all Jelly output.
CLI: `--log <file>`; web: written for every package analysis. **A FILE, not a DB column**, because the
analysis that most needs a log is the one that DIES before any report crosses IPC; every record is a
`writeSync`. Instrumented at the seams: `loggedProgress` decorates the `ProgressReporter` once per layer
and `logger` mirrors into the sink (`debug` regardless of `verbose`). `runJellyAttempt` records the
command line and ONLY `NODE_OPTIONS` from the env (the file is meant to be attachable to a bug
report); Jelly output is streamed line by line. The sink is process-wide (one fork = one package = one
file) except on the server, which writes through the returned sink directly. Each CLI fork writes its
own file, folded in by `mergeScanLogFile` after it resolves OR throws. Per-package phases are not
logged as orchestrator steps (forks interleave). **A step with no `end` means the process was killed —
nothing ever synthesizes a missing end.** Raw on disk, grouped at read time (`digestScanLog`).
