const express = require('express');
const tar = require('tar');
const app = express();

// The untrusted request body is STREAMED (piped) straight into tar.x — the tainted
// input reaches the sink via `.pipe()`, not as a call argument. This is the streamed-
// extraction blind spot: `req` is user input and the piped stream feeds tar.x.
app.post('/upload', (req, res) => {
  req.pipe(tar.x({ cwd: './out' })); // <-- sink: tar.x, fed by the request stream
  req.on('end', () => res.json({ ok: true }));
});

// Control: a chained transform before the sink (`req.pipe(gz()).pipe(tar.x())`)
// must ALSO reach — the pipe-chain root is still the request.
app.post('/upload-gz', (req, res) => {
  req.pipe(passthrough()).pipe(tar.x({ cwd: './out' }));
  res.json({ ok: true });
});
function passthrough() { return require('stream').PassThrough(); }

module.exports = app;
