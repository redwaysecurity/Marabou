// A small static server: it listens on a port, so it may be production runtime.
import http from 'node:http';

http.createServer((req, res) => res.end('ok')).listen(Number(process.env.PORT ?? 3000));
