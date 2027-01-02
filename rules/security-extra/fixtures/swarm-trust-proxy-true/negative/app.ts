import express from 'express';

const app = express();

// Negative: the option is present and explicitly disabled.
app.set('trust proxy', false);

export default app;
