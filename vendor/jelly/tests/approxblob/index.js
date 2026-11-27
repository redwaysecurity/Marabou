// Regression fixture for the Blob/File/URL sandbox stubs.
//
// Approximate interpretation force-executes library code, invoking exported
// functions with a universal Proxy standing in for unresolved values. Reaching
// the REAL Blob/File constructors (or URL.createObjectURL) with such a proxy
// dies inside native code rather than raising a catchable error, so the sandbox
// must stub them. Nothing here is called concretely: the proxied invocation by
// approx is the point.
function upload(parts, name, opts) {
    const b = new Blob(parts, opts);
    const f = new File(parts, name, opts);
    const url = URL.createObjectURL(b);
    URL.revokeObjectURL(url);
    return { b, f, url };
}
function toObjectUrl(x) { return URL.createObjectURL(new Blob([x])); }
module.exports = { upload, toObjectUrl };
