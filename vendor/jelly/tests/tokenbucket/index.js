// Regression fixture: one allocation site, two tokens under the same hints key.
//
// `Patching.registerAllocationSite` keys on `${loc}:${type}`, where `type` is one
// of the FIVE buckets the hints protocol shares with the interpreter — "Object",
// "Array", "Function", "Class", "Prototype". The analysis's own ObjectKind is much
// finer, so Promise, Error, Map, Set, RegExp and Date all land in "Object".
//
// `returnPromiseIterator` (natives/nativehelpers.ts) creates several tokens at the
// SAME call node, and two of them fall in the "Object" bucket:
//   Promise.allSettled  ->  Promise (newSpecialObject) + Object (newObject)
//   Promise.any         ->  Promise (newSpecialObject) + Error  (newSpecialObject)
//
// The map used to be single-valued, so the second registration silently replaced
// the first — a hint for that site then resolved to whichever token the traversal
// happened to reach last — while `logger.error` reported a "token conflict" the
// caller could not act on.
async function settle(tasks) {
  return await Promise.allSettled(tasks);
}

async function firstOf(tasks) {
  return await Promise.any(tasks);
}

module.exports = { settle, firstOf };
