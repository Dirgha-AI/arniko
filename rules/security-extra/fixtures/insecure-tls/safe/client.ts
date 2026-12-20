import https from 'node:https';

const agent = new https.Agent({ rejectUnauthorized: true });
export const client = agent;
