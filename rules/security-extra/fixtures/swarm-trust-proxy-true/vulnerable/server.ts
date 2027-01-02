import express from 'express';

const app = express();

// Vulnerable: trust proxy true lets the caller choose req.ip.
app.set("trust proxy", true);

app.get('/me', (req, res) => res.json({ ip: req.ip }));
