'use strict';
const { WebSocketServer } = require('ws'); const yaml = require('js-yaml');
const wss = new WebSocketServer({ port: 7001 });
wss.on('connection', (socket) => {
  socket.on('message', (data) => { yaml.load(data.toString()); }); // WS message -> sink
});
module.exports = wss;
