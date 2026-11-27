'use strict';
const express = require('express');
const { EventEmitter } = require('events');
const serialize = require('serialize-javascript');
const app = express();
app.use(express.json());
const bus = new EventEmitter();
// Listener uses the emitted payload in the vulnerable call — no static edge from emit.
bus.on('render', ({ state, res }) => res.type('html').send(`<script>window.S=${serialize(state)}</script>`));
app.post('/render', (req, res) => { bus.emit('render', { state: req.body, res }); }); // user input -> emit
module.exports = app;
