import express from 'express';

const app = express();

// Vulnerable: every peer is trusted to set X-Forwarded-For.
app.set('trust proxy', true);

export default app;
