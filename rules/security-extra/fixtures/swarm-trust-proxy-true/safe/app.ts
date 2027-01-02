import express from 'express';

const app = express();

// Safe: only the single reverse proxy in front of the app is trusted.
app.set('trust proxy', 1);

export default app;
