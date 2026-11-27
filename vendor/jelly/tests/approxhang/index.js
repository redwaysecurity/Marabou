// Regression fixture for the per-module approximate-interpretation watchdog.
//
// Approximate interpretation force-executes every exported function. `stuck` then
// runs a regular expression with catastrophic backtracking on a concrete string:
// the work happens entirely inside the NATIVE regex engine, so the instrumented
// `$loop` counter — which only sees loop constructs in transformed JavaScript —
// never gets a chance to stop it. 2^40-ish steps is not an infinite loop, but it
// is indistinguishable from one on any timescale an analysis cares about.
//
// The point is the CLASS of failure, not this particular expression: the
// interpreter stays alive and responsive-looking while making no progress, so the
// 'exit'/'error' handlers on ProcessManager — which cover the child DYING — cannot
// help, and `execute()` awaited a reply that was never coming. Measured on a real
// Next.js micro-frontend: silence from 78 s in at 100% CPU until an external
// SIGKILL 65 minutes later, taking the completed static analysis down with it.
//
// With the watchdog the module is abandoned and the analysis finishes, using the
// hints collected before it — sound, because hints only ADD call-graph edges.
function stuck() {
    return /^(a+)+$/.test("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaab");
}

function ordinary(x) { return x + 1; }

module.exports = { stuck, ordinary };
