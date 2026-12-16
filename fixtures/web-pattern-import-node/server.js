import http from 'node:http';

// A Node server: the panel name comes from the request, so `../lib` leaves
// ./panels/ and loads ./lib/index.js — a file no static import names.
async function handle(req, res) {
  const mod = await import(`./panels/${req.headers['x-panel']}/index.js`);
  res.end(mod.render(req.url));
}

http.createServer(handle).listen(3000);
handle({ headers: {}, url: '/' }, { end() {} });
