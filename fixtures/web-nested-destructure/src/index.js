'use strict';
const express = require('express'); const axios = require('axios');
const api = axios.create({ baseURL: 'https://api.internal/' });
const app = express(); app.use(express.json());
app.post('/fetch', async (req, res) => { const { target: { url } } = req.body; await api.get(url); res.json({ ok: true }); });
module.exports = app;
